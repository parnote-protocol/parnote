// SPDX-License-Identifier: AGPL-3.0-or-later
//! Headless `parnote-maker` daemon entry point (`M2-P1-01`).
//!
//! - Hardens process (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`) before reading any secret.
//! - Installs `SIGUSR1` wired directly to `GLOBAL_SIGUSR1_KILL_SWITCH` (immediately
//!   halting new quotes/inits/confirms while open swaps continue) and `SIGINT`/`SIGTERM`
//!   for clean shutdown.
//! - Loads wallet secret strictly via `--secret-file` (`0600` + `O_NOFOLLOW`),
//!   `--secret-fd`, or `--secret-stdin` (never via CLI argument or env var).
//! - Acquires `SingleWriterLease` on BOTH `data_dir` and `head_dir`, runs boot-time
//!   swap sidecar & WAL recovery BEFORE binding HTTP, starts `MakerAdminServer`
//!   (`0600` UDS) and `MakerHttpServer`, and drives the supervised background tick
//!   loop (active swaps, negotiation recycling, retention closes, alerts).

use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    os::{
        fd::FromRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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
    config::MakerConfig,
    engine::MakerDaemon,
    http_api::{ApiClockAndTip, MakerAdminServer, MakerHttpServer, SystemApiClock},
    risk::GLOBAL_SIGUSR1_KILL_SWITCH,
    sponsor::HttpJitoBundleSubmitter,
    wallet_pool::{WalletRpcPool, WalletWorker},
};
use parnote_sdk_core::{
    adapters::escrow_ed25519::wallet::{
        BuiltLock, CryptoNoteChainWallet, LockCheckRequest, OwnOutgoing, SweepRequest,
        wallet2::{Wallet2, Wallet2Config},
    },
    keys::WalletRoot,
    platform::{
        block_on,
        native::{OsRng, UreqTransport},
    },
    rpc::host_key,
};
use zeroize::Zeroizing;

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

/// Live `Wallet2<UreqTransport>` adapter implementing both `HostWalletCallback`
/// and `HostWalletTwoPhaseCallback` for `WalletRpcPool`.
struct LiveWallet2Worker {
    cfg: Wallet2Config,
    timeout: Duration,
}

impl LiveWallet2Worker {
    fn new(wallet_rpc_url: String, daemon_urls: Vec<String>) -> Result<Self, String> {
        let primary = daemon_urls
            .first()
            .cloned()
            .ok_or_else(|| "at least one target_daemon_url is required".to_string())?;
        let second = daemon_urls.get(1).cloned();
        let cfg = Wallet2Config {
            daemon_url: primary,
            second_daemon_url: second,
            wallet_rpc_url: wallet_rpc_url.clone(),
            ephemeral_wallet_rpc_url: wallet_rpc_url,
            allow_non_loopback_ephemeral_rpc: false,
            asset_type: "ZPH".into(),
        };
        let http = UreqTransport::new(Duration::from_secs(15));
        let _ = Wallet2::new(http, cfg.clone(), &mut OsRng)
            .map_err(|e| format!("Wallet2 config validation: {e}"))?;
        Ok(Self {
            cfg,
            timeout: Duration::from_secs(15),
        })
    }

    fn wallet(&self) -> CommonResult<Wallet2<UreqTransport>> {
        let http = UreqTransport::new(self.timeout);
        Wallet2::new(http, self.cfg.clone(), &mut OsRng).map_err(CommonError::from)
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
        let w = self.wallet()?;
        block_on(w.get_chain_tip()).map_err(CommonError::from)
    }

    fn is_chain_paused(&self) -> CommonResult<bool> {
        let w = self.wallet()?;
        block_on(w.is_chain_paused()).map_err(CommonError::from)
    }

    fn get_receive_address(&self) -> CommonResult<String> {
        let w = self.wallet()?;
        block_on(w.get_receive_address()).map_err(CommonError::from)
    }

    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        let w = self.wallet()?;
        block_on(w.estimate_fee(amount)).map_err(CommonError::from)
    }

    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        let w = self.wallet()?;
        let core_split = split.to_core()?;
        let r =
            block_on(w.send_to_split_address(&core_split, amount)).map_err(CommonError::from)?;
        Ok(CommonLockReceipt {
            tx_hash: r.tx_hash,
            fee: r.fee,
        })
    }

    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        let w = self.wallet()?;
        let core_req = LockCheckRequest {
            split: req.split.to_core()?,
            view_key: parse_scalar_hex(&req.view_key_hex)?,
            asset_type: req.asset_type.clone(),
            target_amount: req.target_amount,
            target_min_conf: req.target_min_conf,
            zeph_height_hint: req.zeph_height_hint,
            bound: req.bound_tx_hash.clone().zip(req.bound_output_key.clone()),
        };
        let v = block_on(w.check_lock_output(&core_req)).map_err(CommonError::from)?;
        Ok(CommonLockVerdict::from(&v))
    }

    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        let w = self.wallet()?;
        let core_req = SweepRequest {
            split: req.split.to_core()?,
            spend_key: parse_scalar_hex(&req.spend_key_hex)?,
            view_key: parse_scalar_hex(&req.view_key_hex)?,
            asset_type: req.asset_type.clone(),
            restore_height: req.restore_height,
            destination: req.destination.clone(),
        };
        let r = block_on(w.sweep_split_output(&core_req)).map_err(CommonError::from)?;
        Ok(CommonSweepReceipt {
            tx_hashes: r.tx_hashes,
            amount: r.amount,
            fee: r.fee,
            remaining_balance: r.remaining_balance,
        })
    }
}

impl HostWalletTwoPhaseCallback for LiveWallet2Worker {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        let w = self.wallet()?;
        let core_split = split.to_core()?;
        let built = block_on(w.build_split_lock(&core_split, amount)).map_err(CommonError::from)?;
        Ok(built.as_ref().map(CommonBuiltLock::from))
    }

    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        let w = self.wallet()?;
        let core_built: BuiltLock = built.into();
        let r = block_on(w.relay_lock(&core_built)).map_err(CommonError::from)?;
        Ok(CommonLockReceipt {
            tx_hash: r.tx_hash,
            fee: r.fee,
        })
    }

    fn own_outgoing_to_split(&self, split: CommonSplitAddress) -> CommonResult<CommonOwnOutgoing> {
        let w = self.wallet()?;
        let core_split = split.to_core()?;
        let o = block_on(w.own_outgoing_to_split(&core_split)).map_err(CommonError::from)?;
        Ok(match o {
            OwnOutgoing::NotFound => CommonOwnOutgoing::NotFound,
            OwnOutgoing::Found { tx_hash } => CommonOwnOutgoing::Found { tx_hash },
            OwnOutgoing::Unknown => CommonOwnOutgoing::Unknown,
            _ => CommonOwnOutgoing::Unknown,
        })
    }

    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> CommonResult<Option<String>> {
        let w = self.wallet()?;
        block_on(w.sweep_confirmed(&tx_hashes, min_conf)).map_err(CommonError::from)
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

fn fetch_reference_mid_e8(url: &str) -> Option<u64> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .build();
    let v: serde_json::Value = agent.get(url).call().ok()?.into_json().ok()?;
    if let Some(u) = v.get("mid_price_e8").and_then(serde_json::Value::as_u64) {
        return Some(u);
    }
    if let Some(s) = v.get("mid_price_e8").and_then(serde_json::Value::as_str) {
        return s.parse::<u64>().ok();
    }
    None
}

fn fetch_latest_blockhash(rpc_urls: &[String]) -> Option<[u8; 32]> {
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(5))
        .build();
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "getLatestBlockhash",
        "params": [{"commitment": "finalized"}]
    });
    for url in rpc_urls {
        if let Ok(resp) = agent.post(url).send_json(body.clone())
            && let Ok(v) = resp.into_json::<serde_json::Value>()
            && let Some(bh_s) = v
                .get("result")
                .and_then(|r| r.get("value"))
                .and_then(|val| val.get("blockhash"))
                .and_then(serde_json::Value::as_str)
            && let Ok(bytes) = bs58::decode(bh_s).into_vec()
            && bytes.len() == 32
        {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return Some(arr);
        }
    }
    None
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
            "parnote-maker v{}\n\nUsage:\n  parnote-maker --config <PATH> (--secret-file <PATH> | --secret-fd <FD> | --secret-stdin)\n  parnote-maker --validate-only --config <PATH>\n  parnote-maker --check-config <PATH>\n\nSignals:\n  SIGUSR1          Engage operator kill switch immediately (halts new quotes/inits; open swaps continue)\n  SIGINT / SIGTERM Graceful daemon shutdown",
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

    let cfg = match MakerConfig::from_file(&path) {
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
        eprintln!("error: daemon mode requires at least 2 distinct solana_rpc_urls in config");
        return ExitCode::from(2);
    }
    if cfg.wallet_rpc_urls.is_empty() || cfg.target_daemon_urls.is_empty() {
        eprintln!(
            "error: daemon mode requires non-empty wallet_rpc_urls and target_daemon_urls in config"
        );
        return ExitCode::from(2);
    }

    // Build CommonClient with verified pins & quorum RPC router.
    let rpc_endpoints: Vec<CommonEndpointConfig> = cfg
        .solana_rpc_urls
        .iter()
        .map(|u| CommonEndpointConfig {
            url: u.clone(),
            wss_url: None,
            operator_id: host_key(u).unwrap_or_else(|_| u.clone()),
            caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
            rps_cap: 50,
            daily_budget: None,
            monthly_budget: None,
            bearer_token: None,
        })
        .collect();
    let _ = fs::create_dir_all(&cfg.data_dir);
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

    // Build bounded WalletRpcPool (every worker strictly supports two_phase).
    let mut workers = Vec::with_capacity(cfg.wallet_rpc_urls.len());
    for (idx, wurl) in cfg.wallet_rpc_urls.iter().enumerate() {
        match LiveWallet2Worker::new(wurl.clone(), cfg.target_daemon_urls.clone()) {
            Ok(w) => {
                let w_arc = Arc::new(w);
                workers.push(Arc::new(WalletWorker {
                    id: idx,
                    wallet: w_arc.clone(),
                    two_phase: Some(w_arc),
                    healthy: AtomicBool::new(true),
                }));
            }
            Err(e) => {
                eprintln!("error initializing wallet-rpc worker {idx} ({wurl}): {e}");
                return ExitCode::from(1);
            }
        }
    }
    let wallet_pool = match WalletRpcPool::try_new(workers, Duration::from_secs(15)) {
        Ok(p) => Arc::new(p),
        Err(e) => {
            eprintln!("error creating WalletRpcPool: {e}");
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
    let admin_sock = cfg.effective_admin_socket_path();
    let tick_ms = cfg.tick_interval_ms.max(100);
    let ref_feed_url = cfg.reference_feed_url.clone();
    let sol_rpcs = cfg.solana_rpc_urls.clone();
    let jito_url = cfg.jito_bundle_url.clone();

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

    if let Some(url) = jito_url {
        daemon.set_sponsor_submitter(Arc::new(HttpJitoBundleSubmitter::new(
            url,
            Duration::from_secs(10),
            3_674_880,
            10_000,
        )));
    }

    let tip_pool = Arc::clone(&wallet_pool);
    let clock_tip: Arc<dyn ApiClockAndTip> = Arc::new(SystemApiClock {
        tip_fn: Arc::new(move || tip_pool.get_chain_tip().unwrap_or(0)),
    });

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

    eprintln!(
        "parnote-maker listening on {} (admin UDS {}, recovered_swaps={})",
        http_server.base_url(),
        admin_server.socket_path.display(),
        daemon.active_count()
    );

    // Supervised background tick loop (`M2-P1-01`).
    let mut tick_count: u64 = 0;
    while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
        let now = now_unix_s();

        // 1. Recycle expired pending negotiations
        daemon.recycle_expired_negotiations(now);
        daemon.prune_expired_sponsor_leases(now);

        // 2. Refresh reference price feed & chain pause state periodically
        if tick_count.is_multiple_of(10) {
            if let Some(ref url) = ref_feed_url
                && let Some(mid) = fetch_reference_mid_e8(url)
                && let Err(e) = daemon.update_reference_feed(mid, now)
            {
                eprintln!("warning: reference feed update rejected: {e}");
            }
            if let Ok(paused) = wallet_pool.is_chain_paused() {
                daemon.set_chain_paused(paused);
            }
            if let Ok(sol_bal) = client.public_sol_balance(None) {
                daemon.update_inventory(sol_bal, u64::MAX / 2);
            }
            wallet_pool.probe_unhealthy_workers();
        }

        // 3. Step all active swaps (continues even while kill-switched!)
        let ids = daemon.active_swap_ids();
        for swap_id in ids {
            if let Err(e) = daemon.step_active_swap(
                &swap_id,
                wallet_pool.clone(),
                Some(wallet_pool.clone()),
                now,
            ) {
                eprintln!("swap {swap_id} step error: {e}");
            }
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

        // 5. Drain and log operator alerts
        for alert in daemon.drain_alerts() {
            eprintln!("OPERATOR_ALERT: {alert:?}");
        }
        for alert in wallet_pool.take_alerts() {
            eprintln!("OPERATOR_ALERT: {alert:?}");
        }

        tick_count = tick_count.wrapping_add(1);
        thread::sleep(Duration::from_millis(tick_ms));
    }

    eprintln!("parnote-maker shutting down cleanly...");
    http_server.stop();
    admin_server.stop();
    ExitCode::SUCCESS
}
