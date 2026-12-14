// SPDX-License-Identifier: AGPL-3.0-or-later
//! Headless `parnote-maker` daemon entry point (`M2-P1-01`, `R2-M2-P1-01`, `R2-M2-P1-02`).
//!
//! - Hardens process (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`) before reading any secret.
//! - Installs `SIGUSR1` wired directly to `GLOBAL_SIGUSR1_KILL_SWITCH` (immediately
//!   halting new quotes/inits/confirms while open swaps continue) and `SIGINT`/`SIGTERM`
//!   for clean shutdown.
//! - Loads wallet secret strictly via `--secret-file` (`0600` + `O_NOFOLLOW`),
//!   `--secret-fd`, or `--secret-stdin` (never via CLI argument or env var).
//! - Wires strictly disjoint `(wallet_rpc_url, ephemeral_wallet_rpc_url)` pairs with one
//!   persistent `Wallet2` client per served Zephyr asset inside each `LiveWallet2Worker`
//!   and real unlocked per-asset balance queries (`R2-M2-P1-01`, Phase 3.5b).
//! - Wires `ArkGroth16Verifier`, live `RootHistory`/nullifier/rent `sponsor_ctx_provider`,
//!   and `HttpJitoBundleSubmitter` when `jito_bundle_url` + `sponsor_vk_path` are configured (`R2-M2-P1-02`).
//! - Serves HTTP handlers from a lock-free `CachedApiClockTip` updated strictly by the
//!   background tick loop (zero `wallet_pool` calls on HTTP threads, `R2-M2-P2-01`).
//! - Exits non-zero on unhealable runtime `MakerError::FatalFsync` so a supervisor
//!   restarts the daemon cleanly (`R2-M2-P2-02`).

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Read,
    os::{
        fd::FromRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::Engine as _;
use curve25519_dalek::Scalar;
use parnote_ffi_common::{
    callbacks::{HostWalletCallback, HostWalletTwoPhaseCallback},
    client::CommonClient,
    error::{CommonError, CommonResult},
    types::{
        CommonBuiltLock, CommonClientConfig, CommonDevnetPinsConfig, CommonEndpointConfig,
        CommonLockCheckRequest, CommonLockReceipt, CommonLockVerdict, CommonOwnOutgoing,
        CommonSplitAddress, CommonSweepReceipt, CommonSweepRequest,
    },
};
use parnote_maker::{
    assets::SplitAssetRegistry,
    config::MakerConfig,
    engine::MakerDaemon,
    error::{HttpErrorCode, MakerError},
    http_api::{ApiClockAndTip, CachedApiClockTip, MakerAdminServer, MakerHttpServer},
    pricing::{FeedUpdate, feed_sample_utc, parse_and_verify_reference_doc},
    risk::GLOBAL_SIGUSR1_KILL_SWITCH,
    sponsor::{ArkGroth16Verifier, HttpJitoBundleSubmitter, SponsorChainContext},
    wallet_pool::{WalletRpcPool, WalletWorker},
};
use parnote_sdk_core::{
    adapters::escrow_ed25519::wallet::{
        BuiltLock, CryptoNoteChainWallet, LockCheckRequest, OwnOutgoing, SweepRequest,
        wallet2::{Wallet2, Wallet2Config},
    },
    consts::{ESCROW_STATE_FULL_LEN, ROOT_HISTORY_BYTES, ROOT_HISTORY_LEN},
    keys::WalletRoot,
    platform::{
        block_on,
        native::{OsRng, UreqTransport},
    },
    pool::{PoolState, nullifier_pda, pool_state_pda},
    rpc::host_key,
    solana::pubkey::Pubkey,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use parnote_maker::rpc_auth::{RpcEndpoint, read_rpc_file};

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    GLOBAL_SIGUSR1_KILL_SWITCH.store(true, Ordering::SeqCst);
}

extern "C" fn handle_shutdown(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: handlers perform only async-signal-safe atomic stores.
    unsafe {
        libc::signal(
            libc::SIGUSR1,
            handle_sigusr1 as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_shutdown as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_shutdown as *const () as libc::sighandler_t,
        );
    }
}

fn harden_process() -> Result<(), String> {
    // SAFETY: standard POSIX/Linux hardening calls with valid arguments.
    unsafe {
        // Carbon S3 L-1: restrict default file creation permissions before touching disk.
        libc::umask(0o077);
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
            return Err("failed to disable core dumps (RLIMIT_CORE=0)".into());
        }
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            return Err("failed to set PR_SET_DUMPABLE=0".into());
        }
    }
    Ok(())
}

fn read_capped_secret(mut reader: impl Read) -> Result<Zeroizing<Vec<u8>>, String> {
    const CAP: usize = 4096;
    let mut buf = Zeroizing::new(Vec::with_capacity(CAP));
    let mut chunk = [0u8; 256];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("read secret failed: {e}"))?;
        if n == 0 {
            break;
        }
        if buf.len() + n > CAP {
            return Err("secret input exceeds 4096-byte safety cap".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

fn load_secret_from_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open secret file {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("fstat secret file {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err("secret file must be a regular file".into());
    }
    // SAFETY: `getuid` has no preconditions.
    let uid = unsafe { libc::getuid() };
    if meta.uid() != uid {
        return Err("secret file owner must match current uid".into());
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "secret file {} has insecure permissions {:04o}; expected 0600 or stricter",
            path.display(),
            mode
        ));
    }
    read_capped_secret(f)
}

type ParsedWalletSecret = (
    WalletRoot,
    Option<Zeroizing<String>>,
    Option<Zeroizing<Vec<u8>>>,
);

fn parse_wallet_root(raw: &Zeroizing<Vec<u8>>) -> Result<ParsedWalletSecret, String> {
    let text = std::str::from_utf8(raw.as_slice())
        .map_err(|_| "wallet secret must be UTF-8 mnemonic or 64-byte hex".to_string())?;
    let trimmed = Zeroizing::new(text.trim().to_string());
    if trimmed.is_empty() {
        return Err("wallet secret is empty".into());
    }
    if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let decoded = Zeroizing::new(hex::decode(trimmed.as_str()).map_err(|e| e.to_string())?);
        let mut arr = Zeroizing::new([0u8; 64]);
        arr.copy_from_slice(&decoded);
        let root = WalletRoot::from_bytes(*arr);
        Ok((root, None, Some(decoded)))
    } else {
        let root = WalletRoot::from_mnemonic(trimmed.as_str(), "")
            .map_err(|e| format!("invalid BIP-39 mnemonic: {e}"))?;
        Ok((root, Some(trimmed), None))
    }
}

/// Parses the unlocked balance of one wire asset (`ZPH`, `ZSD`, `ZRS`, `ZYS`)
/// from `zephyr-wallet-rpc` `get_balance({"all_assets": true})` JSON
/// (`R2-M2-P1-01`, per asset since Phase 3.5b). The top-level
/// `unlocked_balance` fallback is the wallet's default asset and is trusted
/// for `ZPH` only, or for a single-asset chain (`XMR` on `monero-wallet-rpc`,
/// which has no `balances` list).
fn parse_unlocked_balance(result: &Value, wire_asset: &str) -> Option<u64> {
    if let Some(balances) = result.get("balances").and_then(Value::as_array) {
        let mut total = 0u64;
        for entry in balances {
            if entry.get("asset_type").and_then(Value::as_str) == Some(wire_asset) {
                let unlocked = entry.get("unlocked_balance").and_then(Value::as_u64)?;
                total = total.saturating_add(unlocked);
            }
        }
        return Some(total);
    }
    if (wire_asset == "ZPH"
        || parnote_sdk_core::adapters::escrow_ed25519::is_single_asset_wire(wire_asset))
        && let Some(unlocked) = result.get("unlocked_balance").and_then(Value::as_u64)
    {
        return Some(unlocked);
    }
    if result.as_object().is_some_and(|m| m.is_empty()) {
        return Some(0);
    }
    None
}

/// Live persistent `Wallet2<UreqTransport>` worker using strictly disjoint
/// `wallet_rpc_url` (main sending wallet) and `ephemeral_wallet_rpc_url`
/// (`check_lock_output` / `sweep_split_output`) so ephemeral `close_wallet`
/// calls NEVER disturb the maker's hot wallet (`R2-M2-P1-01`).
///
/// Phase 3.5b: it holds one `Wallet2` per served asset (same endpoints,
/// `asset_type` = that asset's wire tag) behind ONE mutex, so the ephemeral
/// wallet-rpc still has exactly one client at a time. Sends pick the wallet of
/// the asset the engine bound to the split address and refuse an unbound
/// split; lock checks and sweeps pick the wallet of their request's asset.
struct LiveWallet2Worker {
    wallet_rpc_url: String,
    /// Disjoint hot-wallet instances (sending/balance/tip; NEVER locked by ephemeral scans, `Carbon S3 H-2`).
    hot_wallets: Mutex<BTreeMap<String, Wallet2<UreqTransport>>>,
    /// Disjoint ephemeral-wallet instances (`check_lock_output` / `sweep_split_output`, `Carbon S3 H-2`).
    ephemeral_wallets: Mutex<BTreeMap<String, Wallet2<UreqTransport>>>,
    /// Wire asset of the wallet used for asset-independent calls (tip, pause,
    /// fee estimate, receive address, `relay_tx`, sweep confirmations).
    default_asset: String,
    registry: Arc<SplitAssetRegistry>,
    http: ureq::Agent,
}

impl LiveWallet2Worker {
    fn new(
        wallet_rpc_url: String,
        ephemeral_wallet_rpc_url: String,
        daemon_urls: Vec<String>,
        rpc_timeout: Duration,
        wire_assets: &[&'static str],
        registry: Arc<SplitAssetRegistry>,
    ) -> Result<Self, String> {
        let norm = |s: &str| s.trim().trim_end_matches('/').to_ascii_lowercase();
        if norm(&wallet_rpc_url) == norm(&ephemeral_wallet_rpc_url) {
            return Err(format!(
                "ephemeral_wallet_rpc_url '{}' must be strictly disjoint from wallet_rpc_url",
                parnote_maker::rpc_auth::redact_url(&ephemeral_wallet_rpc_url)
            ));
        }
        let primary = daemon_urls
            .first()
            .cloned()
            .ok_or_else(|| "at least one target_daemon_url is required".to_string())?;
        let second = daemon_urls.get(1).cloned();
        let default_asset = wire_assets
            .first()
            .map(|a| a.to_string())
            .ok_or_else(|| "at least one served asset is required".to_string())?;
        let mut hot_wallets = BTreeMap::new();
        let mut ephemeral_wallets = BTreeMap::new();
        for asset in wire_assets {
            let cfg = Wallet2Config {
                daemon_url: primary.clone(),
                second_daemon_url: second.clone(),
                wallet_rpc_url: wallet_rpc_url.clone(),
                ephemeral_wallet_rpc_url: ephemeral_wallet_rpc_url.clone(),
                allow_non_loopback_ephemeral_rpc: false,
                asset_type: (*asset).into(),
            };
            let hot = Wallet2::new(
                UreqTransport::with_timeout(Duration::from_secs(15), true),
                cfg.clone(),
                &mut OsRng,
            )
            .map_err(|e| format!("Wallet2 hot config validation ({asset}): {e}"))?;
            let eph = Wallet2::new(
                UreqTransport::with_timeout(rpc_timeout, true),
                cfg,
                &mut OsRng,
            )
            .map_err(|e| format!("Wallet2 ephemeral config validation ({asset}): {e}"))?;
            hot_wallets.insert(asset.to_string(), hot);
            ephemeral_wallets.insert(asset.to_string(), eph);
        }
        let balance_timeout = Duration::from_secs(15);
        let http = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(Duration::from_secs(5))
            .timeout_read(balance_timeout)
            .timeout(balance_timeout)
            .build();
        Ok(Self {
            wallet_rpc_url,
            hot_wallets: Mutex::new(hot_wallets),
            ephemeral_wallets: Mutex::new(ephemeral_wallets),
            default_asset,
            registry,
            http,
        })
    }

    /// Runs `f` on the hot wallet of `wire_asset` (never blocked by ephemeral scans, `Carbon S3 H-2`).
    fn with_wallet<T>(
        &self,
        wire_asset: &str,
        f: impl FnOnce(&Wallet2<UreqTransport>) -> CommonResult<T>,
    ) -> CommonResult<T> {
        let g = self.hot_wallets.lock().unwrap_or_else(|p| p.into_inner());
        let w = g.get(wire_asset).ok_or_else(|| CommonError::Wallet {
            message: format!("asset {wire_asset:?} is not served by this maker"),
        })?;
        f(w)
    }

    /// Runs `f` on the isolated ephemeral wallet of `wire_asset` (`Carbon S3 H-2`).
    fn with_ephemeral_wallet<T>(
        &self,
        wire_asset: &str,
        f: impl FnOnce(&Wallet2<UreqTransport>) -> CommonResult<T>,
    ) -> CommonResult<T> {
        let g = self
            .ephemeral_wallets
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let w = g.get(wire_asset).ok_or_else(|| CommonError::Wallet {
            message: format!("asset {wire_asset:?} is not served by this maker"),
        })?;
        f(w)
    }

    /// The wire asset bound to a split address by the engine; an unbound
    /// split is refused so a lock is never sent in a guessed asset.
    fn bound_asset(&self, split_address: &str) -> CommonResult<String> {
        self.registry
            .get(split_address)
            .ok_or_else(|| CommonError::Wallet {
                message: "no asset bound to this split address; refusing to guess the lock asset"
                    .into(),
            })
    }

    /// The wallet for a lock send or own-history lookup: the split's bound
    /// asset, which must equal the SDK's `asset_type` (from the swap's
    /// WAL-authenticated terms). Either missing or mismatched refuses before
    /// any RPC (Phase 3.5b audit R1 `P1-02`).
    fn lock_asset(&self, split_address: &str, asset_type: &str) -> CommonResult<String> {
        let bound = self.bound_asset(split_address)?;
        if bound != asset_type {
            return Err(CommonError::Wallet {
                message: format!(
                    "lock asset_type {asset_type:?} does not match the split's bound asset {bound:?}"
                ),
            });
        }
        Ok(bound)
    }

    /// The wallet for a lock check or sweep: the request's asset, which must
    /// match the split's binding when one exists (`Neg-2`).
    fn request_asset(&self, split_address: &str, asset_type: &str) -> CommonResult<String> {
        if let Some(bound) = self.registry.get(split_address)
            && bound != asset_type
        {
            return Err(CommonError::Wallet {
                message: format!(
                    "asset_type {asset_type:?} does not match the split's bound asset {bound:?}"
                ),
            });
        }
        Ok(asset_type.to_string())
    }

    /// Queries the real unlocked balance of each wire asset directly from the
    /// main `wallet_rpc_url` in one `get_balance` call (`R2-M2-P1-01`,
    /// `R2-M2-P2-08`, Phase 3.5b).
    fn query_unlocked_balances(&self) -> Result<BTreeMap<String, u64>, String> {
        let url = format!("{}/json_rpc", self.wallet_rpc_url.trim_end_matches('/'));
        let shown = parnote_maker::rpc_auth::redact_url(&url);
        // `all_assets` is a zephyr-wallet-rpc parameter; monero-wallet-rpc takes none.
        let single = self
            .hot_wallets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .all(|w| w.single_asset());
        let params = if single {
            json!({ "account_index": 0 })
        } else {
            json!({ "account_index": 0, "all_assets": true })
        };
        let resp: Value = self
            .http
            .post(&url)
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": "0",
                "method": "get_balance",
                "params": params
            }))
            .map_err(|e| format!("wallet-rpc get_balance {shown}: {e}"))?
            .into_json()
            .map_err(|e| format!("wallet-rpc get_balance JSON: {e}"))?;
        if let Some(err) = resp.get("error")
            && !err.is_null()
        {
            return Err(format!("wallet-rpc get_balance error: {err}"));
        }
        let res = resp
            .get("result")
            .ok_or_else(|| "wallet-rpc get_balance missing result".to_string())?;
        let assets: Vec<String> = self
            .hot_wallets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .keys()
            .cloned()
            .collect();
        let mut out = BTreeMap::new();
        for a in assets {
            let v = parse_unlocked_balance(res, &a)
                .ok_or_else(|| format!("wallet-rpc get_balance missing unlocked {a} balance"))?;
            out.insert(a, v);
        }
        Ok(out)
    }
}

fn parse_scalar_hex(h: &str) -> CommonResult<Scalar> {
    let bytes: [u8; 32] = hex::decode(h)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| CommonError::Encoding {
            message: "expected 32-byte scalar hex".into(),
        })?;
    Ok(Scalar::from_bytes_mod_order(bytes))
}

impl HostWalletCallback for LiveWallet2Worker {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.with_wallet(&self.default_asset, |w| {
            block_on(w.get_chain_tip()).map_err(CommonError::from)
        })
    }

    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.with_wallet(&self.default_asset, |w| {
            block_on(w.is_chain_paused()).map_err(CommonError::from)
        })
    }

    fn get_receive_address(&self) -> CommonResult<String> {
        self.with_wallet(&self.default_asset, |w| {
            block_on(w.get_receive_address()).map_err(CommonError::from)
        })
    }

    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        self.with_wallet(&self.default_asset, |w| {
            block_on(w.estimate_fee(amount)).map_err(CommonError::from)
        })
    }

    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        let asset = self.lock_asset(&split.address, &asset_type)?;
        let core_split = split.to_core()?;
        self.with_wallet(&asset, |w| {
            let r = block_on(w.send_to_split_address(&core_split, amount))
                .map_err(CommonError::from)?;
            Ok(CommonLockReceipt {
                tx_hash: r.tx_hash,
                fee: r.fee,
            })
        })
    }

    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        let asset = self.request_asset(&req.split.address, &req.asset_type)?;
        let core_req = LockCheckRequest {
            split: req.split.to_core()?,
            view_key: parse_scalar_hex(&req.view_key_hex)?,
            asset_type: req.asset_type.clone(),
            target_amount: req.target_amount,
            target_min_conf: req.target_min_conf,
            zeph_height_hint: req.zeph_height_hint,
            bound: req.bound_tx_hash.clone().zip(req.bound_output_key.clone()),
        };
        self.with_ephemeral_wallet(&asset, |w| {
            let v = block_on(w.check_lock_output(&core_req)).map_err(CommonError::from)?;
            Ok(CommonLockVerdict::from(&v))
        })
    }

    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        let asset = self.request_asset(&req.split.address, &req.asset_type)?;
        let core_req = SweepRequest {
            split: req.split.to_core()?,
            spend_key: parse_scalar_hex(&req.spend_key_hex)?,
            view_key: parse_scalar_hex(&req.view_key_hex)?,
            asset_type: req.asset_type.clone(),
            restore_height: req.restore_height,
            destination: req.destination.clone(),
        };
        self.with_ephemeral_wallet(&asset, |w| {
            let r = block_on(w.sweep_split_output(&core_req)).map_err(CommonError::from)?;
            Ok(CommonSweepReceipt {
                tx_hashes: r.tx_hashes,
                amount: r.amount,
                fee: r.fee,
                remaining_balance: r.remaining_balance,
            })
        })
    }
}

impl HostWalletTwoPhaseCallback for LiveWallet2Worker {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        let asset = self.lock_asset(&split.address, &asset_type)?;
        let core_split = split.to_core()?;
        self.with_wallet(&asset, |w| {
            let built =
                block_on(w.build_split_lock(&core_split, amount)).map_err(CommonError::from)?;
            Ok(built.as_ref().map(CommonBuiltLock::from))
        })
    }

    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        // `relay_tx` relays the signed transaction as built (asset already fixed).
        let core_built: BuiltLock = built.into();
        self.with_wallet(&self.default_asset, |w| {
            let r = block_on(w.relay_lock(&core_built)).map_err(CommonError::from)?;
            Ok(CommonLockReceipt {
                tx_hash: r.tx_hash,
                fee: r.fee,
            })
        })
    }

    fn own_outgoing_to_split(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
        let asset = self.lock_asset(&split.address, &asset_type)?;
        let core_split = split.to_core()?;
        self.with_wallet(&asset, |w| {
            let o = block_on(w.own_outgoing_to_split(&core_split)).map_err(CommonError::from)?;
            Ok(match o {
                OwnOutgoing::NotFound => CommonOwnOutgoing::NotFound,
                OwnOutgoing::Found { tx_hash } => CommonOwnOutgoing::Found { tx_hash },
                OwnOutgoing::Unknown => CommonOwnOutgoing::Unknown,
                _ => CommonOwnOutgoing::Unknown,
            })
        })
    }

    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> CommonResult<Option<String>> {
        self.with_wallet(&self.default_asset, |w| {
            block_on(w.sweep_confirmed(&tx_hashes, min_conf)).map_err(CommonError::from)
        })
    }

    fn incoming_amounts_for_split(
        &self,
        _split: CommonSplitAddress,
        _view_key_hex: String,
        _restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        // Maker persists exact `target_amount` in atomic SwapSidecar; candidate rescan is unused.
        Ok(Vec::new())
    }
}

fn now_unix_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Fetches one reference-feed document and validates it for `asset`
/// (`parse_reference_doc`: the document must echo the asset; only
/// `zephyr:ZPH` may use the pre-3.5b schema without `asset`).
fn fetch_reference_doc(
    url: &str,
    asset: &str,
    signing_pk: Option<&Pubkey>,
    max_pr_age_secs: i64,
) -> Result<parnote_maker::pricing::ReferenceDoc, String> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(5))
        .build();
    let shown = parnote_maker::rpc_auth::redact_url(url);
    let v: Value = match agent.get(url).call() {
        Ok(r) => r
            .into_json()
            .map_err(|e| format!("{shown}: JSON: {}", e.kind()))?,
        Err(ureq::Error::Status(code, _)) => return Err(format!("{shown}: HTTP {code}")),
        Err(ureq::Error::Transport(t)) => return Err(format!("{shown}: transport {:?}", t.kind())),
    };
    parse_and_verify_reference_doc(&v, asset, signing_pk, now_unix_s(), max_pr_age_secs)
        .map_err(|e| format!("{shown}: {e}"))
}

/// SDK router endpoint for one configured Solana RPC URL: the wire URL (no
/// fragment) plus the `#bearer=` token as `bearer_token`, which the SDK sends
/// only as an `Authorization: Bearer` header (`C-P1-01`).
fn solana_endpoint_config(raw: &str) -> Result<CommonEndpointConfig, String> {
    let ep = RpcEndpoint::parse(raw)?;
    let operator_id = host_key(ep.wire_url()).map_err(|e| {
        format!(
            "solana_rpc_url {}: {}",
            ep.redacted(),
            ep.scrub(&e.to_string())
        )
    })?;
    Ok(CommonEndpointConfig {
        url: ep.wire_url().to_string(),
        wss_url: None,
        operator_id,
        caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
        rps_cap: 50,
        daily_budget: None,
        monthly_budget: None,
        bearer_token: ep.bearer_token().map(ToString::to_string),
    })
}

/// Solana JSON-RPC `POST` with failover across `rpc_urls`. Each URL may carry
/// `#bearer=<token>` (`C-P1-01`): the fragment is stripped from the wire URL,
/// the token travels only as `Authorization: Bearer`, and errors name the
/// endpoint only as `scheme://host[:port]/<redacted>`.
fn rpc_post(rpc_urls: &[String], method: &str, params: Value) -> Result<Value, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(10))
        .timeout(Duration::from_secs(12))
        .build();
    rpc_post_with_agent(&agent, rpc_urls, method, params)
}

fn rpc_post_with_agent(
    agent: &ureq::Agent,
    rpc_urls: &[String],
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    let mut last_err = "no Solana RPC URLs configured".to_string();
    for raw in rpc_urls {
        let ep = match RpcEndpoint::parse(raw) {
            Ok(ep) => ep,
            Err(e) => {
                last_err = format!("{method}: {e}");
                continue;
            }
        };
        let red = ep.redacted();
        match ep.post(agent).send_json(body.clone()) {
            Ok(resp) => match resp.into_json::<Value>() {
                Ok(v) => {
                    if let Some(err) = v.get("error")
                        && !err.is_null()
                    {
                        last_err = format!("{red} {method}: {err}");
                        continue;
                    }
                    return Ok(v.get("result").cloned().unwrap_or(Value::Null));
                }
                Err(e) => last_err = format!("{red} {method} JSON: {}", ep.scrub(&e.to_string())),
            },
            Err(e) => last_err = format!("{method}: {}", ep.describe_error(&e)),
        }
    }
    Err(last_err)
}

fn fetch_account_data(rpc_urls: &[String], pubkey_b58: &str) -> Result<Option<Vec<u8>>, String> {
    let res = rpc_post(
        rpc_urls,
        "getAccountInfo",
        json!([pubkey_b58, { "commitment": "finalized", "encoding": "base64" }]),
    )?;
    let Some(val) = res.get("value").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let data_b64 = val
        .get("data")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .ok_or_else(|| "getAccountInfo missing base64 data".to_string())?;
    base64::engine::general_purpose::STANDARD
        .decode(data_b64)
        .map(Some)
        .map_err(|e| format!("getAccountInfo base64: {e}"))
}

fn fetch_rent_exemption(rpc_urls: &[String], data_len: usize) -> Result<u64, String> {
    rpc_post(
        rpc_urls,
        "getMinimumBalanceForRentExemption",
        json!([data_len]),
    )?
    .as_u64()
    .ok_or_else(|| "getMinimumBalanceForRentExemption missing u64".to_string())
}

fn fetch_latest_blockhash(rpc_urls: &[String]) -> Option<[u8; 32]> {
    let res = rpc_post(
        rpc_urls,
        "getLatestBlockhash",
        json!([{ "commitment": "finalized" }]),
    )
    .ok()?;
    let bh_s = res
        .get("value")
        .and_then(|val| val.get("blockhash"))
        .and_then(Value::as_str)?;
    let bytes = bs58::decode(bh_s).into_vec().ok()?;
    bytes.try_into().ok()
}

/// Loads `ArkGroth16Verifier` from a compressed `VerifyingKey` file or a SHA-256
/// pinned `ProverKey` file (`R2-M2-P1-02`).
fn load_sponsor_verifier(
    vk_path: &Path,
    pin_sha256_hex: Option<&str>,
) -> Result<ArkGroth16Verifier, String> {
    let bytes = fs::read(vk_path)
        .map_err(|e| format!("read sponsor_vk_path {}: {e}", vk_path.display()))?;
    if let Some(pin_hex) = pin_sha256_hex {
        let pin_vec =
            hex::decode(pin_hex).map_err(|e| format!("invalid sponsor_vk_sha256_hex: {e}"))?;
        let pin: [u8; 32] = pin_vec
            .try_into()
            .map_err(|_| "sponsor_vk_sha256_hex must be 32 bytes".to_string())?;
        ArkGroth16Verifier::from_pinned_pk_bytes(&bytes, &pin).map_err(|e| e.to_string())
    } else {
        ArkGroth16Verifier::from_vk_bytes(&bytes).map_err(|e| e.to_string())
    }
}

/// Builds a live `SponsorChainContext` from on-chain `PoolState`, `RootHistory`,
/// and live rent exemption floors (`R2-M2-P1-02`).
fn fetch_live_sponsor_context(
    rpc_urls: &[String],
    pool_program_id: Pubkey,
    jito_tip_lamports: u64,
) -> parnote_maker::error::Result<SponsorChainContext> {
    let pool_pda = pool_state_pda(&pool_program_id).0.to_base58();
    let state_raw = fetch_account_data(rpc_urls, &pool_pda)
        .map_err(|e| MakerError::http(HttpErrorCode::SponsorUnavailable, e))?
        .ok_or_else(|| {
            MakerError::http(
                HttpErrorCode::SponsorUnavailable,
                "on-chain PoolState account missing",
            )
        })?;
    let pool_state = PoolState::decode(&state_raw).map_err(|e| {
        MakerError::http(
            HttpErrorCode::SponsorUnavailable,
            format!("PoolState decode failed: {e}"),
        )
    })?;
    let rh_b58 = pool_state.root_history.to_base58();
    let rh_raw = fetch_account_data(rpc_urls, &rh_b58)
        .map_err(|e| MakerError::http(HttpErrorCode::SponsorUnavailable, e))?
        .ok_or_else(|| {
            MakerError::http(
                HttpErrorCode::SponsorUnavailable,
                "on-chain RootHistory account missing",
            )
        })?;
    if rh_raw.len() != ROOT_HISTORY_BYTES {
        return Err(MakerError::http(
            HttpErrorCode::SponsorUnavailable,
            format!("unexpected RootHistory length {}", rh_raw.len()),
        ));
    }
    let mut known_roots = Vec::with_capacity(ROOT_HISTORY_LEN + 1);
    if pool_state.current_root != [0u8; 32] {
        known_roots.push(pool_state.current_root);
    }
    for i in 0..ROOT_HISTORY_LEN {
        let r: [u8; 32] = rh_raw[32 * i..32 * i + 32].try_into().expect("32");
        if r != [0u8; 32] {
            known_roots.push(r);
        }
    }
    let state_rent = fetch_rent_exemption(rpc_urls, ESCROW_STATE_FULL_LEN)
        .map_err(|e| MakerError::http(HttpErrorCode::SponsorUnavailable, e))?;
    let rent_min_0 = fetch_rent_exemption(rpc_urls, 0)
        .map_err(|e| MakerError::http(HttpErrorCode::SponsorUnavailable, e))?;
    let recent_blockhashes = fetch_latest_blockhash(rpc_urls).into_iter().collect();
    Ok(SponsorChainContext {
        pool_program_id,
        root_history: pool_state.root_history,
        frozen_alt_key: None,
        state_rent_lamports: state_rent,
        rent_min_0_lamports: rent_min_0,
        gas_and_tip_lamports: jito_tip_lamports.saturating_add(15_000),
        known_roots,
        spent_nullifiers: Vec::new(),
        recent_blockhashes,
    })
}

fn main() -> ExitCode {
    if let Err(e) = harden_process() {
        eprintln!("error: process hardening failed: {e}");
        return ExitCode::from(1);
    }
    install_signal_handlers();

    let raw_args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let args: Vec<String> = raw_args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();

    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "parnote-maker v{}\n\nUsage:\n  parnote-maker --config <PATH> (--secret-file <PATH> | --secret-fd <FD> | --secret-stdin) [--rpc-file <PATH>]\n  parnote-maker --validate-only --config <PATH> [--rpc-file <PATH>]\n  parnote-maker --check-config <PATH> [--rpc-file <PATH>]\n\n  --rpc-file <PATH>  One Solana RPC URL per line (blank and # comment lines skipped), read in-process so\n                     keyed URLs never reach argv; replaces config solana_rpc_urls before validation.\n                     A URL may end with #bearer=<token>: the fragment is never sent and the token\n                     travels only as an Authorization: Bearer header.\n\nSignals:\n  SIGUSR1          Engage operator kill switch immediately (halts new quotes/inits; open swaps continue)\n  SIGINT / SIGTERM Graceful daemon shutdown",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("parnote-maker {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--secret" || a == "--mnemonic") {
        eprintln!(
            "error: passing secrets on the command line is forbidden; use --secret-file (0600), --secret-fd, or --secret-stdin"
        );
        return ExitCode::from(2);
    }

    let validate_only = args
        .iter()
        .any(|a| a == "--validate-only" || a == "--check-config");
    let config_path = args
        .windows(2)
        .find(|w| w[0] == "--config" || w[0] == "--check-config")
        .map(|w| PathBuf::from(&w[1]))
        .or_else(|| {
            std::env::var("PARNOTE_MAKER_CONFIG")
                .ok()
                .map(PathBuf::from)
        });

    let Some(path) = config_path else {
        eprintln!("error: provide --config <PATH> or set PARNOTE_MAKER_CONFIG");
        return ExitCode::from(2);
    };

    let rpc_override = match args.windows(2).find(|w| w[0] == "--rpc-file") {
        Some(w) => match read_rpc_file(std::path::Path::new(&w[1])) {
            Ok(urls) => Some(urls),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(2);
            }
        },
        None if args.last().is_some_and(|a| a == "--rpc-file") => {
            eprintln!("error: --rpc-file requires a value");
            return ExitCode::from(2);
        }
        None => None,
    };

    let cfg = match MakerConfig::from_file_with_rpc_override(&path, rpc_override) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    if validate_only {
        println!(
            "OK: config valid (env={}, escrow={}, fee_bps={}, max_pending={} < gap_limit={}, admin_sock={})",
            cfg.env,
            cfg.escrow_program_id,
            cfg.deployer_fee_bps,
            cfg.max_pending_negotiations,
            cfg.gap_limit,
            cfg.effective_admin_socket_path().display()
        );
        return ExitCode::SUCCESS;
    }

    // Load wallet secret strictly via --secret-file (0600, O_NOFOLLOW), --secret-fd, or --secret-stdin.
    let secret_file = args
        .windows(2)
        .find(|w| w[0] == "--secret-file")
        .map(|w| PathBuf::from(&w[1]));
    let secret_fd = args
        .windows(2)
        .find(|w| w[0] == "--secret-fd")
        .and_then(|w| w[1].parse::<i32>().ok());
    let secret_stdin = args.iter().any(|a| a == "--secret-stdin");

    let secret_sources = usize::from(secret_file.is_some())
        + usize::from(secret_fd.is_some())
        + usize::from(secret_stdin);
    if secret_sources != 1 {
        eprintln!(
            "error: daemon mode requires exactly one of --secret-file <PATH>, --secret-fd <FD>, or --secret-stdin (or pass --validate-only)"
        );
        return ExitCode::from(2);
    }

    let raw_secret = if let Some(sf) = secret_file {
        load_secret_from_file(&sf)
    } else if let Some(fd) = secret_fd {
        if fd < 0 {
            Err("invalid --secret-fd".into())
        } else {
            // SAFETY: caller explicitly handed over readable file descriptor `fd`.
            let f = unsafe { File::from_raw_fd(fd) };
            read_capped_secret(f)
        }
    } else {
        read_capped_secret(std::io::stdin())
    };
    let raw_secret = match raw_secret {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let (root, mnemonic_opt, root_bytes_opt) = match parse_wallet_root(&raw_secret) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    drop(raw_secret);

    if cfg.solana_rpc_urls.len() < 2 {
        eprintln!(
            "error: daemon mode requires at least 2 distinct Solana RPC URLs (config solana_rpc_urls or --rpc-file)"
        );
        return ExitCode::from(2);
    }
    if cfg.wallet_rpc_urls.is_empty()
        || cfg.ephemeral_wallet_rpc_urls.len() != cfg.wallet_rpc_urls.len()
        || cfg.target_daemon_urls.is_empty()
    {
        eprintln!(
            "error: daemon mode requires non-empty wallet_rpc_urls, matching disjoint ephemeral_wallet_rpc_urls, and target_daemon_urls in config"
        );
        return ExitCode::from(2);
    }

    // Build CommonClient with verified pins & quorum RPC router.
    let rpc_endpoints: Vec<CommonEndpointConfig> = match cfg
        .solana_rpc_urls
        .iter()
        .map(|u| solana_endpoint_config(u))
        .collect::<Result<_, _>>()
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let mut data_db = fs::DirBuilder::new();
    data_db.recursive(true).mode(0o700);
    let _ = data_db.create(&cfg.data_dir);
    let _ = fs::set_permissions(&cfg.data_dir, fs::Permissions::from_mode(0o700));
    let client_cfg = CommonClientConfig {
        endpoints: rpc_endpoints,
        allow_private_urls: cfg.allow_private_urls,
        registry_url: None,
        registry_signer_pubkey: None,
        safety_allow_registry: false,
        http_timeout_ms: 15_000,
        rent_ttl_ms: 60_000,
        max_cache_entries: 512,
        burned_keys_path: Some(
            cfg.data_dir
                .join("burned_keys.json")
                .to_string_lossy()
                .into_owned(),
        ),
        key_allocator_path: Some(
            cfg.data_dir
                .join("key_allocator.json")
                .to_string_lossy()
                .into_owned(),
        ),
    };

    let client = match cfg.env.as_str() {
        "prod" => CommonClient::new_mainnet(
            mnemonic_opt.as_ref().map(|m| m.as_str().to_string()),
            String::new(),
            root_bytes_opt.as_ref().map(|b| b.as_slice().to_vec()),
            client_cfg,
            None,
            None,
            None,
            None,
        ),
        _ => {
            let Some(dp) = cfg.devnet_pins.as_ref() else {
                eprintln!("error: env='dev' live daemon requires devnet_pins in config");
                return ExitCode::from(2);
            };
            CommonClient::new_devnet(
                mnemonic_opt.as_ref().map(|m| m.as_str().to_string()),
                String::new(),
                root_bytes_opt.as_ref().map(|b| b.as_slice().to_vec()),
                client_cfg,
                CommonDevnetPinsConfig {
                    pool_program_id: dp.pool_program_id.clone(),
                    pool_elf_len: dp.pool_elf_len,
                    pool_elf_sha256_hex: dp.pool_elf_sha256_hex.clone(),
                    escrow_program_id: dp.escrow_program_id.clone(),
                    escrow_elf_len: dp.escrow_elf_len,
                    escrow_elf_sha256_hex: dp.escrow_elf_sha256_hex.clone(),
                    deployer_fee_bps: dp.deployer_fee_bps,
                    deployer_fee_recipient: dp.deployer_fee_recipient.clone(),
                },
                None,
                None,
                None,
                None,
            )
        }
    };
    let client = match client {
        Ok(c) => Arc::new(c),
        Err(e) => {
            eprintln!("error initializing CommonClient: {e}");
            return ExitCode::from(1);
        }
    };
    // Fable S3 L4: drop raw mnemonic / root bytes immediately after CommonClient init.
    drop(mnemonic_opt);
    drop(root_bytes_opt);

    // Phase 3.5b: one Wallet2 per served asset inside every worker, routed by
    // the split -> asset bindings the engine writes before each wallet call.
    let served_assets: Vec<(String, &'static str)> = cfg
        .effective_assets()
        .iter()
        .filter_map(|a| {
            cfg.wire_asset_for(&a.chain_tag)
                .map(|w| (a.chain_tag.clone(), w))
        })
        .collect();
    let wire_assets: Vec<&'static str> = served_assets.iter().map(|(_, w)| *w).collect();
    let split_registry = Arc::new(SplitAssetRegistry::new());

    // Build bounded WalletRpcPool with strictly disjoint main + ephemeral RPCs (`R2-M2-P1-01`).
    let mut workers = Vec::with_capacity(cfg.wallet_rpc_urls.len());
    let mut live_workers = Vec::with_capacity(cfg.wallet_rpc_urls.len());
    for (idx, (wurl, eph_url)) in cfg
        .wallet_rpc_urls
        .iter()
        .zip(cfg.ephemeral_wallet_rpc_urls.iter())
        .enumerate()
    {
        match LiveWallet2Worker::new(
            wurl.clone(),
            eph_url.clone(),
            cfg.target_daemon_urls.clone(),
            Duration::from_secs(cfg.ephemeral_call_timeout_s),
            &wire_assets,
            Arc::clone(&split_registry),
        ) {
            Ok(w) => {
                let w_arc = Arc::new(w);
                live_workers.push(Arc::clone(&w_arc));
                workers.push(Arc::new(WalletWorker {
                    id: idx,
                    wallet: w_arc.clone(),
                    two_phase: Some(w_arc),
                    healthy: AtomicBool::new(true),
                }));
            }
            Err(e) => {
                eprintln!(
                    "error initializing wallet-rpc worker {idx} ({}): {e}",
                    parnote_maker::rpc_auth::redact_url(wurl)
                );
                return ExitCode::from(1);
            }
        }
    }
    let wallet_pool = match WalletRpcPool::try_new(workers, Duration::from_secs(15)) {
        Ok(p) => Arc::new(
            p.with_ephemeral_call_timeout(Duration::from_secs(cfg.ephemeral_call_timeout_s)),
        ),
        Err(e) => {
            eprintln!("error creating WalletRpcPool: {e}");
            return ExitCode::from(1);
        }
    };
    // G3-F19: the tip refresher reads the daemon through its own Wallet2
    // instance, never through the worker queue: queued behind a long
    // ephemeral lock check, its 15 s call timed out and marked the only
    // worker unhealthy.
    let tip_reader = match (
        cfg.wallet_rpc_urls.first(),
        cfg.ephemeral_wallet_rpc_urls.first(),
    ) {
        (Some(w), Some(e)) => match LiveWallet2Worker::new(
            w.clone(),
            e.clone(),
            cfg.target_daemon_urls.clone(),
            Duration::from_secs(15),
            &wire_assets,
            Arc::new(SplitAssetRegistry::new()),
        ) {
            Ok(r) => Arc::new(r),
            Err(e) => {
                eprintln!("error initializing target tip reader: {e}");
                return ExitCode::from(1);
            }
        },
        _ => {
            eprintln!("error: no wallet-rpc URLs for the target tip reader");
            return ExitCode::from(1);
        }
    };

    let target_dest = match cfg
        .target_destination
        .clone()
        .ok_or_else(|| "missing target_destination".to_string())
        .or_else(|_| wallet_pool.get_receive_address().map_err(|e| e.to_string()))
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error determining target_destination: {e}");
            return ExitCode::from(1);
        }
    };
    let settle_dest = cfg
        .settle_destination
        .clone()
        .unwrap_or_else(|| client.wallet_public_solana_address());
    let bind_addr = cfg.bind_addr.clone();
    let tor_bind_addr = cfg.tor_bind_addr.clone();
    let admin_sock = cfg.effective_admin_socket_path();
    let tick_ms = cfg.tick_interval_ms.max(100);
    let asset_feeds: Vec<(String, String)> = cfg
        .effective_assets()
        .into_iter()
        .filter_map(|a| a.reference_feed_url.map(|u| (a.chain_tag, u)))
        .collect();
    let feed_interval = parnote_maker::background::feed_refresh_interval(cfg.max_feed_age_s);
    let sol_rpcs = cfg.solana_rpc_urls.clone();
    let jito_url = cfg.jito_bundle_url.clone();
    let jito_tip_lamports = cfg.jito_tip_lamports;
    let sponsor_vk_path = cfg.sponsor_vk_path.clone();
    let sponsor_vk_sha = cfg.sponsor_vk_sha256_hex.clone();
    let feed_signing_pk = match cfg.reference_feed_signing_pubkey() {
        Ok(pk) => pk,
        Err(e) => {
            eprintln!("error parsing reference_feed_signing_pubkey_hex: {e}");
            return ExitCode::from(1);
        }
    };
    let feed_max_pr_age_secs = cfg.max_pr_age_secs;
    let pool_program_id_opt = cfg
        .pool_program_id
        .as_deref()
        .or_else(|| cfg.devnet_pins.as_ref().map(|d| d.pool_program_id.as_str()))
        .and_then(|s| Pubkey::from_base58(s).ok());

    // Acquire leases on data_dir + head_dir AND run boot-time swap sidecar/WAL recovery BEFORE binding HTTP!
    let kill_switch = Arc::new(AtomicBool::new(
        GLOBAL_SIGUSR1_KILL_SWITCH.load(Ordering::SeqCst),
    ));
    let daemon = match MakerDaemon::new(
        cfg,
        &root,
        Arc::clone(&client),
        target_dest,
        settle_dest,
        None,
        None,
        kill_switch,
    ) {
        Ok(d) => Arc::new(d),
        Err(e) => {
            eprintln!("error starting MakerDaemon: {e}");
            return ExitCode::from(1);
        }
    };

    // Phase 3.5b: the engine binds split addresses to wire assets in the same
    // registry the wallet workers read.
    daemon.set_split_asset_registry(Arc::clone(&split_registry));

    // Unpin split slots in WalletRpcPool whenever a swap leaves `active` (`R2-M2-P1-01`).
    {
        let unpin_pool = Arc::clone(&wallet_pool);
        daemon.set_on_split_unpin(Arc::new(move |split_addr| {
            unpin_pool.unpin_split(split_addr);
        }));
    }

    // Audit `O-F1`: pin every split to one wallet worker and fsync that worker
    // ID into the swap sidecar before any lock is built or sent; restores the
    // persisted pins of resumed swaps before the first tick steps them.
    {
        let pin_pool = Arc::clone(&wallet_pool);
        daemon.set_split_pre_pin(Arc::new(move |split_addr, preferred| {
            pin_pool.pre_pin_split(split_addr, preferred)
        }));
    }

    // Wire NEW-3 sponsorship (`ArkGroth16Verifier` + cached RootHistory/rent/blockhash + persistent
    // nullifier RPC checker + Jito, `R2-M2-P1-02`, `Fable S3 M2, L5`, `SVC-D-02`).
    #[allow(clippy::type_complexity)]
    let mut sponsor_ctx_refresh: Option<(
        Arc<Mutex<Option<SponsorChainContext>>>,
        Vec<String>,
        Pubkey,
        u64,
    )> = None;
    if let (Some(url), Some(vk_path), Some(pool_pid)) =
        (jito_url, sponsor_vk_path, pool_program_id_opt)
    {
        match load_sponsor_verifier(&vk_path, sponsor_vk_sha.as_deref()) {
            Ok(verifier) => {
                daemon.set_sponsor_verifier(Arc::new(verifier));
                let cached_ctx: Arc<Mutex<Option<SponsorChainContext>>> = Arc::new(Mutex::new(
                    fetch_live_sponsor_context(&sol_rpcs, pool_pid, jito_tip_lamports).ok(),
                ));
                let ctx_read = Arc::clone(&cached_ctx);
                let rpcs_for_ctx = sol_rpcs.clone();
                daemon.set_sponsor_context_provider(Arc::new(move || {
                    if let Some(c) = ctx_read.lock().unwrap_or_else(|p| p.into_inner()).clone() {
                        return Ok(c);
                    }
                    fetch_live_sponsor_context(&rpcs_for_ctx, pool_pid, jito_tip_lamports)
                }));
                sponsor_ctx_refresh =
                    Some((cached_ctx, sol_rpcs.clone(), pool_pid, jito_tip_lamports));
                let rpcs_for_nf = sol_rpcs.clone();
                let nf_agent = Arc::new(
                    ureq::AgentBuilder::new()
                        .redirects(0)
                        .timeout_connect(Duration::from_secs(4))
                        .timeout_read(Duration::from_secs(5))
                        .timeout(Duration::from_secs(6))
                        .build(),
                );
                daemon.set_sponsor_nullifier_checker(Arc::new(move |nf: &[u8; 32]| {
                    let nf_pda = nullifier_pda(&pool_pid, nf).0.to_base58();
                    let val = rpc_post_with_agent(
                        &nf_agent,
                        &rpcs_for_nf,
                        "getMultipleAccounts",
                        json!([[nf_pda], { "encoding": "base64", "commitment": "confirmed" }]),
                    )
                    .map_err(|e| MakerError::http(HttpErrorCode::SponsorUnavailable, e))?;
                    let exists = val
                        .get("value")
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .is_some_and(|item| !item.is_null());
                    Ok(exists)
                }));
                let state_rent =
                    fetch_rent_exemption(&sol_rpcs, ESCROW_STATE_FULL_LEN).unwrap_or(3_674_880);
                daemon.set_sponsor_submitter(Arc::new(HttpJitoBundleSubmitter::new(
                    url,
                    Duration::from_secs(10),
                    state_rent,
                    jito_tip_lamports,
                )));
            }
            Err(e) => {
                eprintln!("warning: sponsorship disabled (failed to load sponsor_vk_path): {e}");
            }
        }
    }

    // R2-M2-P2-01: HTTP reads cached target tip only (NEVER calls wallet_pool on HTTP threads!).
    let cached_tip = Arc::new(CachedApiClockTip::new(120));
    if let Ok(initial_tip) = wallet_pool.get_chain_tip() {
        cached_tip.update_tip(initial_tip, now_unix_s());
    }
    let clock_tip: Arc<dyn ApiClockAndTip> = cached_tip.clone();

    let mut admin_server =
        match MakerAdminServer::start(&admin_sock, Arc::clone(&daemon), Arc::clone(&clock_tip)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error starting MakerAdminServer: {e}");
                return ExitCode::from(1);
            }
        };
    let mut http_server =
        match MakerHttpServer::start(&bind_addr, Arc::clone(&daemon), Arc::clone(&clock_tip)) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error starting MakerHttpServer: {e}");
                admin_server.stop();
                return ExitCode::from(1);
            }
        };
    let mut tor_server = if let Some(ref tbind) = tor_bind_addr {
        match MakerHttpServer::start_tor(tbind, Arc::clone(&daemon), Arc::clone(&clock_tip)) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("error starting isolated Tor MakerHttpServer on {tbind}: {e}");
                http_server.stop();
                admin_server.stop();
                return ExitCode::from(1);
            }
        }
    } else {
        None
    };

    eprintln!(
        "parnote-maker listening on {} (admin UDS {}, recovered_swaps={}, pending_recoveries={})",
        http_server.base_url(),
        admin_server.socket_path.display(),
        daemon.active_count(),
        daemon.pending_recovery_count()
    );

    // G3-F17: the reference feed and the cached target tip refresh on their own
    // threads, so a slow or hung swap step can never starve them (a stale feed
    // turns every quote into `503 PRICE_STALE`; a stale tip pauses `/swap/init`).
    let background_stop = Arc::new(AtomicBool::new(false));
    let mut background_jobs = Vec::new();
    // Phase 3.5b: one refresher per served asset, so a slow or failing feed of
    // one asset never delays another asset's price.
    for (asset, url) in asset_feeds.clone() {
        let feed_daemon = Arc::clone(&daemon);
        let job_name = format!("maker-feed-refresh-{}", asset.trim_start_matches("zephyr:"));
        match parnote_maker::background::spawn_periodic(
            &job_name,
            feed_interval,
            Arc::clone(&background_stop),
            move || match fetch_reference_doc(
                &url,
                &asset,
                feed_signing_pk.as_ref(),
                feed_max_pr_age_secs,
            ) {
                Ok(doc) => {
                    // Audit R1 Fable `P2-2` / Carbon `P2-02`: age the sample by
                    // the feed's own data time, and move the reserve ratio
                    // only together with an accepted price sample.
                    match feed_daemon.apply_asset_feed_doc(
                        &asset,
                        doc.mid_price_e8,
                        doc.reserve_ratio_bps,
                        feed_sample_utc(&doc, now_unix_s()),
                    ) {
                        Ok(FeedUpdate::Accepted) => {}
                        Ok(FeedUpdate::RegimeShiftConfirmed {
                            from_e8,
                            to_e8,
                            samples,
                            first_seen_utc,
                        }) => eprintln!(
                            "info: reference feed regime shift confirmed asset={asset} after {samples} consistent samples from_e8={from_e8} to_e8={to_e8} first_seen_utc={first_seen_utc}"
                        ),
                        Err(e) => {
                            eprintln!("warning: reference feed update rejected asset={asset}: {e}")
                        }
                    }
                }
                Err(e) => eprintln!("warning: reference feed unavailable asset={asset}: {e}"),
            },
        ) {
            Ok(h) => background_jobs.push(h),
            Err(e) => {
                eprintln!("error starting reference feed refresher: {e}");
                http_server.stop();
                admin_server.stop();
                return ExitCode::from(1);
            }
        }
    }
    {
        let tip_pool = tip_reader;
        let tip_cache = cached_tip.clone();
        match parnote_maker::background::spawn_periodic(
            "maker-tip-refresh",
            Duration::from_secs(20),
            Arc::clone(&background_stop),
            move || {
                if let Ok(tip) = tip_pool.get_chain_tip() {
                    tip_cache.update_tip(tip, now_unix_s());
                }
            },
        ) {
            Ok(h) => background_jobs.push(h),
            Err(e) => {
                eprintln!("error starting target tip refresher: {e}");
                http_server.stop();
                admin_server.stop();
                return ExitCode::from(1);
            }
        }
    }

    if let Some((cached_ctx, rpcs_c, pool_pid_c, tip_c)) = sponsor_ctx_refresh
        && let Ok(h) = parnote_maker::background::spawn_periodic(
            "maker-sponsor-ctx-refresh",
            Duration::from_secs(2),
            Arc::clone(&background_stop),
            move || {
                if let Ok(fresh) = fetch_live_sponsor_context(&rpcs_c, pool_pid_c, tip_c) {
                    let mut g = cached_ctx.lock().unwrap_or_else(|p| p.into_inner());
                    // Keep rolling recent blockhashes (up to 16) so in-flight bundles validate cleanly.
                    let mut bhs = fresh.recent_blockhashes.clone();
                    if let Some(prev) = g.as_ref() {
                        for bh in &prev.recent_blockhashes {
                            if !bhs.contains(bh) && bhs.len() < 16 {
                                bhs.push(*bh);
                            }
                        }
                    }
                    let mut updated = fresh;
                    updated.recent_blockhashes = bhs;
                    *g = Some(updated);
                }
            },
        )
    {
        background_jobs.push(h);
    }

    // Supervised background tick loop (`M2-P1-01`, `R2-M2-P1-01`, `R2-M2-P2-01/02/05`).
    let mut tick_count: u64 = 0;
    let mut fatal_exit = false;
    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        let now = now_unix_s();

        // 1. Recycle expired pending negotiations, sponsor leases, and retry failed recoveries
        daemon.recycle_expired_negotiations(now);
        daemon.prune_expired_sponsor_leases(now);
        daemon.retry_pending_recoveries(now);

        // 2. Refresh chain pause and real SOL + unlocked target balances (the target tip
        //    and the reference feed run on their own threads, G3-F17).
        if tick_count.is_multiple_of(10) {
            if let Ok(paused) = wallet_pool.is_chain_paused() {
                daemon.set_chain_paused(paused);
            }
            if let Ok(sol_bal) = client.public_sol_balance(None) {
                daemon.update_sol_inventory(sol_bal);
            }
            // R2-M2-P1-01 & Fable S3 M3: Poll ALL hot wallet workers and compute the
            // conservative minimum unlocked balance per served asset, recording freshness.
            let mut merged_balances: BTreeMap<String, u64> = BTreeMap::new();
            let mut polled_ok = 0usize;
            for lw in &live_workers {
                match lw.query_unlocked_balances() {
                    Ok(balances) => {
                        polled_ok += 1;
                        for (wire, v) in balances {
                            merged_balances
                                .entry(wire)
                                .and_modify(|cur| *cur = (*cur).min(v))
                                .or_insert(v);
                        }
                    }
                    Err(e) => {
                        eprintln!("warning: hot wallet balance poll failed: {e}");
                    }
                }
            }
            if polled_ok > 0 {
                for (chain_tag, wire) in &served_assets {
                    if let Some(v) = merged_balances.get(*wire) {
                        daemon.update_target_inventory_at(chain_tag, *v, now);
                    }
                }
            }
            wallet_pool.probe_unhealthy_workers();
        }

        // 3. Step all active swaps concurrently across a bounded pool (max 8 workers,
        //    deadline-prioritized, continues even while kill-switched! `Carbon S3 H-6`).
        for (swap_id, res) in daemon.step_all_active_swaps_concurrent(
            wallet_pool.clone(),
            Some(wallet_pool.clone()),
            now,
            8,
        ) {
            if let Err(e) = res {
                eprintln!("swap {swap_id} step error: {e}");
                // R2-M2-P2-02: Unhealable runtime WAL/fsync error -> exit non-zero for supervisor restart!
                if matches!(e, MakerError::FatalFsync { .. }) {
                    eprintln!(
                        "CRITICAL: exiting non-zero for supervisor restart after unhealable fsync error"
                    );
                    fatal_exit = true;
                }
            }
        }
        if fatal_exit {
            break;
        }

        // 4. Execute due 30-day Alice retention closes
        if tick_count.is_multiple_of(60) && !daemon.due_retention_closes(now).is_empty() {
            let bh = fetch_latest_blockhash(&sol_rpcs);
            for res in daemon.execute_due_retention_closes(now, bh) {
                if let Err(e) = res {
                    eprintln!("retention close error: {e}");
                }
            }
        }

        // 5. Drain and log step decisions (G3-F19) and operator alerts
        for line in daemon.drain_step_log() {
            eprintln!("{line}");
        }
        for alert in daemon.drain_alerts() {
            eprintln!("OPERATOR_ALERT: {alert:?}");
        }
        for alert in wallet_pool.take_alerts() {
            eprintln!("OPERATOR_ALERT: {alert:?}");
        }

        tick_count = tick_count.wrapping_add(1);
        thread::sleep(Duration::from_millis(tick_ms));
    }

    eprintln!("parnote-maker shutting down...");
    background_stop.store(true, Ordering::SeqCst);
    for h in background_jobs {
        let _ = h.join();
    }
    if let Some(mut ts) = tor_server.take() {
        ts.stop();
    }
    http_server.stop();
    admin_server.stop();
    if fatal_exit {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Test-only re-inclusion of the library module so the binary's tests can use
/// its `#[cfg(test)]` one-shot HTTP server helpers.
#[cfg(test)]
#[allow(dead_code)]
#[path = "rpc_auth.rs"]
mod rpc_auth_for_tests;

#[cfg(test)]
mod bearer_rpc_tests {
    use crate::rpc_auth_for_tests::test_support::{closed_port_url, serve_once};

    use super::*;

    #[test]
    fn rpc_post_sends_bearer_header_and_strips_fragment() {
        let (base, h) = serve_once(200, r#"{"jsonrpc":"2.0","id":1,"result":7}"#);
        let urls = vec![format!("{base}/a#bearer=secret-tok")];
        let v = rpc_post(&urls, "getSlot", json!([])).expect("rpc");
        assert_eq!(v, json!(7));
        let head = h.join().expect("join");
        assert_eq!(head.lines().next(), Some("POST /a HTTP/1.1"));
        assert!(
            head.lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer secret-tok"))
        );
    }

    #[test]
    fn rpc_post_errors_do_not_leak_token() {
        let (base, h) = serve_once(403, "{}");
        let urls = vec![format!("{base}/a#bearer=secret-tok")];
        let e = rpc_post(&urls, "getSlot", json!([])).expect_err("403");
        h.join().expect("join");
        assert!(
            e.contains("403") && !e.contains("secret-tok") && !e.contains("/a"),
            "{e}"
        );
        let urls = vec![
            format!("{}/a#bearer=secret-tok", closed_port_url()),
            "https://h.example/a#bearer=bad secret-tok".to_string(),
        ];
        let e = rpc_post(&urls, "getSlot", json!([])).expect_err("all fail");
        assert!(!e.contains("secret-tok"), "{e}");
    }

    #[test]
    fn sdk_endpoint_gets_wire_url_and_bearer_token() {
        let ep = solana_endpoint_config("https://sol-dev.parnote.org/a#bearer=secret-tok")
            .expect("endpoint");
        assert_eq!(ep.url, "https://sol-dev.parnote.org/a");
        assert_eq!(ep.bearer_token.as_deref(), Some("secret-tok"));
        assert!(!format!("{ep:?}").contains("secret-tok"));
        let ep = solana_endpoint_config("https://rpc.second.example").expect("endpoint");
        assert!(ep.bearer_token.is_none());
    }
}

#[cfg(test)]
mod multi_asset_worker_tests {
    use super::*;

    fn worker(reg: Arc<SplitAssetRegistry>) -> LiveWallet2Worker {
        LiveWallet2Worker::new(
            "http://127.0.0.1:1".into(),
            "http://127.0.0.1:2".into(),
            vec!["http://127.0.0.1:3".into()],
            Duration::from_secs(1),
            &["ZPH", "ZSD", "ZRS", "ZYS"],
            reg,
        )
        .expect("worker")
    }

    fn split(addr: &str) -> CommonSplitAddress {
        CommonSplitAddress {
            prefix: 1,
            spend_hex: "00".repeat(32),
            view_hex: "00".repeat(32),
            address: addr.into(),
        }
    }

    /// Phase 3.5b: sends never guess an asset, and a lock check or sweep must
    /// name the split's bound asset (all 12 cross-asset pairs refused before
    /// any RPC).
    #[test]
    fn worker_routes_by_bound_asset_and_refuses_mismatch() {
        let reg = Arc::new(SplitAssetRegistry::new());
        let w = worker(Arc::clone(&reg));
        assert!(w.bound_asset("ZEPHYRu").is_err(), "unbound split");
        assert!(
            w.send_to_split_address(split("ZEPHYRu"), "ZPH".into(), 1)
                .unwrap_err()
                .to_string()
                .contains("refusing to guess")
        );
        assert!(
            w.build_split_lock(split("ZEPHYRu"), "ZPH".into(), 1)
                .is_err()
        );
        assert!(
            w.own_outgoing_to_split(split("ZEPHYRu"), "ZPH".into())
                .is_err()
        );
        let mut refused = 0;
        for bound in ["ZPH", "ZSD", "ZRS", "ZYS"] {
            let addr = format!("ZEPHYR{bound}");
            reg.bind(&addr, bound).unwrap();
            assert_eq!(w.bound_asset(&addr).unwrap(), bound);
            for asked in ["ZPH", "ZSD", "ZRS", "ZYS"] {
                let r = w.request_asset(&addr, asked);
                // Phase 3.5b audit R1 `P1-02`: a lock send or own-history
                // lookup must name the bound asset too.
                let l = w.lock_asset(&addr, asked);
                if asked == bound {
                    assert_eq!(r.unwrap(), bound);
                    assert_eq!(l.unwrap(), bound);
                } else {
                    assert!(r.is_err(), "{bound} <- {asked}");
                    assert!(l.is_err(), "lock {bound} <- {asked}");
                    assert!(
                        w.send_to_split_address(split(&addr), asked.into(), 1)
                            .unwrap_err()
                            .to_string()
                            .contains("does not match the split's bound asset")
                    );
                    assert!(w.build_split_lock(split(&addr), asked.into(), 1).is_err());
                    assert!(w.own_outgoing_to_split(split(&addr), asked.into()).is_err());
                    refused += 1;
                }
            }
        }
        assert_eq!(refused, 12);
        // An unserved asset has no wallet.
        assert!(w.with_wallet("XMR", |_| Ok(())).is_err());
        let narrow = LiveWallet2Worker::new(
            "http://127.0.0.1:1".into(),
            "http://127.0.0.1:2".into(),
            vec!["http://127.0.0.1:3".into()],
            Duration::from_secs(1),
            &["ZPH"],
            Arc::new(SplitAssetRegistry::new()),
        )
        .unwrap();
        assert!(narrow.with_wallet("ZSD", |_| Ok(())).is_err());
        assert!(
            LiveWallet2Worker::new(
                "http://127.0.0.1:1".into(),
                "http://127.0.0.1:2".into(),
                vec!["http://127.0.0.1:3".into()],
                Duration::from_secs(1),
                &[],
                Arc::new(SplitAssetRegistry::new()),
            )
            .is_err()
        );
    }

    #[test]
    fn unlocked_balance_is_parsed_per_asset() {
        let res = json!({"balances": [
            {"asset_type": "ZPH", "balance": 9, "unlocked_balance": 7},
            {"asset_type": "ZSD", "balance": 5, "unlocked_balance": 4},
            {"asset_type": "ZYS", "balance": 3, "unlocked_balance": 3},
        ]});
        assert_eq!(parse_unlocked_balance(&res, "ZPH"), Some(7));
        assert_eq!(parse_unlocked_balance(&res, "ZSD"), Some(4));
        assert_eq!(
            parse_unlocked_balance(&res, "ZRS"),
            Some(0),
            "absent asset = 0"
        );
        assert_eq!(parse_unlocked_balance(&res, "ZYS"), Some(3));
        // The top-level fallback is the default asset: trusted for ZPH only.
        let flat = json!({"balance": 9, "unlocked_balance": 7});
        assert_eq!(parse_unlocked_balance(&flat, "ZPH"), Some(7));
        assert_eq!(parse_unlocked_balance(&flat, "ZSD"), None);
        assert_eq!(parse_unlocked_balance(&json!({}), "ZRS"), Some(0));
        // monero-wallet-rpc: top-level totals only, trusted for XMR where the SDK enables it.
        let monero = json!({"balance": 12, "unlocked_balance": 10, "per_subaddress": []});
        assert_eq!(
            parse_unlocked_balance(&monero, "XMR"),
            cfg!(feature = "devnet").then_some(10)
        );
        assert_eq!(parse_unlocked_balance(&monero, "ZSD"), None);
        let bad = json!({"balances": [{"asset_type": "ZSD", "balance": 5}]});
        assert_eq!(
            parse_unlocked_balance(&bad, "ZSD"),
            None,
            "missing unlocked_balance fails closed"
        );
    }
}
