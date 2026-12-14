// SPDX-License-Identifier: AGPL-3.0-or-later
//! `parnote-walletd` command line.
//!
//! ```text
//! parnote-walletd init            [--data-dir DIR] [--passphrase-file FILE]
//! parnote-walletd serve           [--data-dir DIR] [--config FILE]
//!                                 [--confirmer tty|hook|none] [--confirm-hook PATH]
//!                                 [--unlock-tty | --passphrase-file FILE] [--no-tor]
//!                                 [--network devnet|mainnet] [--allow-devnet-https-over-tor]
//!                                 [--zephyr-node-a URL] [--zephyr-node-b URL]
//! parnote-walletd confirm         (dialog program for the hook confirmer)
//! parnote-walletd verify-receipt FILE (--pubkey HEX | --allow-self-signed)
//! parnote-walletd version
//! ```
//!
//! Exit codes: `0` success, `1` runtime failure, `2` usage error (every
//! subcommand: unknown command or option, missing or malformed value), `3`
//! receipt verification failure, `4` a receipt whose signature is
//! self-consistent but whose signer is not a trusted key
//! (`--allow-self-signed`). `verify-receipt` exits `0` only for a receipt
//! signed by the key given with `--pubkey`: the envelope's own key proves
//! nothing, anyone can sign with a key of their own.
//!
//! At start, on Linux, the process makes itself non-dumpable
//! (`PR_SET_DUMPABLE 0`: no core dump, no same-user `ptrace` or
//! `/proc/<pid>/mem` read) and sets `RLIMIT_CORE` to `0`. On macOS it denies
//! debugger attach (`PT_DENY_ATTACH`) and sets `RLIMIT_CORE` to `0`; on
//! Windows it sets a protected process DACL without `PROCESS_VM_READ`.

#![forbid(unsafe_code)]

#[cfg(unix)]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use parnote_walletd::clock::{Clock, SystemClock};
use parnote_walletd::config::wallet_rpc_target;
use parnote_walletd::config::{Network, Policy, TargetChain};
use parnote_walletd::confirmer::{self, Confirmer, HookConfirmer, NoConfirmer, TtyConfirmer};
use parnote_walletd::daemon::{Daemon, Deps};
use parnote_walletd::engine::{EngineConfig, FfiSwapEngine};
use parnote_walletd::executor::SwapEngine;
use parnote_walletd::http::{Credentials, HttpClient};
use parnote_walletd::keystore::{KdfParams, KeystoreFile, UnlockedKeys};
use parnote_walletd::nodes::{HttpNodePair, NodePair, UnconfiguredNodes};
use parnote_walletd::paths::{Layout, MAX_PRIVATE_FILE, ensure_private_dir, read_private_file};
use parnote_walletd::quote::MakerHttpQuoteSource;
use parnote_walletd::receipt;
use parnote_walletd::telemetry::Telemetry;
use parnote_walletd::tor::{NetMonitor, NetPolicy, RustlsWrap, TorTransport};
use parnote_walletd::wal::FileWalStore;
use parnote_walletd::zephyr::{self, ZephyrRpcBackend, ZephyrRpcConfig, ZephyrWalletBackend};
use parnote_walletd::zephyr_embedded::{self, EmbeddedZephyrBackend};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const USAGE: &str = "usage: parnote-walletd <init|serve|confirm|verify-receipt|version> [options]\n\
  init            [--data-dir DIR] [--passphrase-file FILE]\n\
  serve           [--data-dir DIR] [--config FILE] [--confirmer tty|hook|none] [--confirm-hook PATH]\n\
                  [--unlock-tty | --passphrase-file FILE] [--no-tor]\n\
                  [--network devnet|mainnet] [--allow-devnet-https-over-tor]\n\
                  [--zephyr-node-a URL] [--zephyr-node-b URL]\n\
  confirm         read one prompt on stdin, ask on the terminal, print one verdict\n\
  verify-receipt  FILE (--pubkey HEX | --allow-self-signed)\n\
  version";

struct Args {
    rest: Vec<String>,
}

/// A command failure: a usage error (exit `2`) or a runtime failure (exit `1`).
enum Failure {
    Usage(String),
    Runtime(String),
}

impl From<String> for Failure {
    fn from(s: String) -> Self {
        Failure::Runtime(s)
    }
}

impl Args {
    fn flag(&mut self, name: &str) -> bool {
        match self.rest.iter().position(|a| a == name) {
            Some(i) => {
                self.rest.remove(i);
                true
            }
            None => false,
        }
    }

    fn value(&mut self, name: &str) -> Result<Option<String>, Failure> {
        match self.rest.iter().position(|a| a == name) {
            Some(i) if i + 1 < self.rest.len() => {
                let v = self.rest.remove(i + 1);
                self.rest.remove(i);
                Ok(Some(v))
            }
            Some(_) => Err(Failure::Usage(format!("{name} needs a value"))),
            None => Ok(None),
        }
    }

    fn done(&self) -> Result<(), Failure> {
        match self.rest.first() {
            Some(a) => Err(Failure::Usage(format!("unexpected argument {a}"))),
            None => Ok(()),
        }
    }
}

fn log(v: Value) {
    let mut v = v;
    v["ts_ms"] = json!(SystemClock.now_ms());
    eprintln!("{v}");
}

fn layout(a: &mut Args) -> Result<Layout, Failure> {
    match a.value("--data-dir")? {
        Some(d) => Ok(Layout::new(PathBuf::from(d))),
        None => Layout::default_root().map(Layout::new).map_err(|e| Failure::Runtime(e.to_string())),
    }
}

/// Reads a passphrase file once: no symlink, a regular `0600` file of this
/// user, at most 64 KiB, checked on the open descriptor
/// ([`read_private_file`]), into a buffer wiped on drop.
fn read_passphrase_file(p: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut b = read_private_file(p, MAX_PRIVATE_FILE).map_err(|e| format!("{}: {e}", p.display()))?;
    if b.last() == Some(&b'\n') {
        b.pop();
        if b.last() == Some(&b'\r') {
            b.pop();
        }
    }
    if b.is_empty() {
        return Err("empty passphrase".into());
    }
    Ok(b)
}

/// Longest passphrase read from the terminal.
#[cfg_attr(not(unix), allow(dead_code))]
const MAX_TTY_PASSPHRASE: usize = 1024;

/// Reads one line, byte by byte (no buffered reader keeps a copy), into a
/// buffer allocated once at its final size and wiped on drop (the Unix
/// terminal prompt; Windows takes `--passphrase-file`).
#[cfg_attr(not(unix), allow(dead_code))]
fn read_secret_line(r: &mut impl std::io::Read) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_TTY_PASSPHRASE));
    let mut b = Zeroizing::new([0u8; 1]);
    loop {
        match r.read(&mut b[..]) {
            Ok(0) => break,
            Ok(_) if b[0] == b'\n' => break,
            Ok(_) => {
                if line.len() >= MAX_TTY_PASSPHRASE {
                    return Err("passphrase too long".into());
                }
                line.push(b[0]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err("empty passphrase".into());
    }
    Ok(line)
}

/// Prompts on the controlling terminal with echo off.
#[cfg(unix)]
fn read_passphrase_tty(prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
    let tty =
        std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|e| format!("/dev/tty: {e}"))?;
    let saved = tcgetattr(&tty).map_err(|e| e.to_string())?;
    let mut quiet = saved.clone();
    quiet.local_flags.remove(LocalFlags::ECHO);
    quiet.local_flags.insert(LocalFlags::ECHONL);
    let mut w = tty.try_clone().map_err(|e| e.to_string())?;
    let _ = write!(w, "{prompt}");
    let _ = w.flush();
    tcsetattr(&tty, SetArg::TCSAFLUSH, &quiet).map_err(|e| e.to_string())?;
    let r = read_secret_line(&mut &tty);
    let _ = tcsetattr(&tty, SetArg::TCSAFLUSH, &saved);
    r
}

/// One hardening step that failed: its name and the OS error. Hardening
/// is best effort (walletd still serves without it), but a failure is
/// logged as a `hardening_failed` warning, never silently dropped.
type HardeningFailure = (&'static str, String);

fn hardening_step<E: std::fmt::Display>(out: &mut Vec<HardeningFailure>, step: &'static str, r: Result<(), E>) {
    if let Err(e) = r {
        out.push((step, e.to_string()));
    }
}

/// Process hardening at start (Linux): not dumpable, no core files.
#[cfg(target_os = "linux")]
fn harden_process() -> Vec<HardeningFailure> {
    use nix::sys::resource::{Resource, setrlimit};
    let mut failed = Vec::new();
    hardening_step(&mut failed, "prctl_set_dumpable_0", nix::sys::prctl::set_dumpable(false));
    hardening_step(&mut failed, "rlimit_core_0", setrlimit(Resource::RLIMIT_CORE, 0, 0));
    failed
}

/// Process hardening at start (macOS): `PT_DENY_ATTACH` (no debugger or
/// same-user `task_for_pid` attach) and no core files (`RLIMIT_CORE` 0).
/// secmem-proc 0.3.9's `disable_tracing_prctl` is the macOS
/// `ptrace(PT_DENY_ATTACH)` call (its `cfg` covers Linux, FreeBSD and
/// macOS); there is no separate `ptrace` component.
#[cfg(target_os = "macos")]
fn harden_process() -> Vec<HardeningFailure> {
    let mut failed = Vec::new();
    hardening_step(&mut failed, "ptrace_deny_attach", secmem_proc::components::disable_tracing_prctl());
    hardening_step(&mut failed, "rlimit_core_0", secmem_proc::components::disable_core_dumps_rlimit());
    failed
}

/// Process hardening at start (Windows): a protected process DACL granting
/// only `PROCESS_QUERY_LIMITED_INFORMATION`, `PROCESS_TERMINATE` and
/// `SYNCHRONIZE`, so no same-user process can read walletd's memory
/// (`PROCESS_VM_READ`) or inject into it.
#[cfg(windows)]
fn harden_process() -> Vec<HardeningFailure> {
    let mut failed = Vec::new();
    hardening_step(&mut failed, "process_dacl", secmem_proc::components::set_default_dacl_winapi());
    failed
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn harden_process() -> Vec<HardeningFailure> {
    vec![("platform", "no process hardening on this platform".into())]
}

/// Hardens the process and logs every step that failed as a warning.
fn harden_and_log() {
    for (step, error) in harden_process() {
        log(json!({"event": "hardening_failed", "level": "warn", "step": step, "error": error}));
    }
}

#[cfg(not(unix))]
fn read_passphrase_tty(_prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    Err("terminal passphrase entry is not available on this platform; use --passphrase-file".into())
}

fn cmd_init(mut a: Args) -> Result<(), Failure> {
    let l = layout(&mut a)?;
    let pf = a.value("--passphrase-file")?;
    a.done()?;
    // The data root first, private, before anything is created under it.
    ensure_private_dir(&l.root).map_err(|e| format!("{}: {e}", l.root.display()))?;
    let pass = match pf {
        Some(p) => read_passphrase_file(Path::new(&p))?,
        None => {
            let p1 = read_passphrase_tty("New walletd passphrase: ")?;
            let p2 = read_passphrase_tty("Repeat passphrase: ")?;
            if *p1 != *p2 {
                return Err(String::from("passphrases differ").into());
            }
            p1
        }
    };
    let keys = UnlockedKeys::generate();
    let f = KeystoreFile::seal(&keys, &pass, KdfParams::standard()).map_err(|e| e.to_string())?;
    f.save_new(&l.keystore()).map_err(|e| e.to_string())?;
    println!("{}", json!({"keystore": l.keystore().display().to_string(), "device_pubkey": f.device_pubkey}));
    Ok(())
}

fn tor_transport(l: &Layout, no_tor: bool) -> Result<Option<Arc<dyn TorTransport>>, String> {
    if no_tor {
        return Ok(None);
    }
    #[cfg(feature = "tor-arti")]
    {
        for d in [l.walletd_dir(), l.walletd_dir().join("arti"), l.arti_state(), l.arti_cache()] {
            ensure_private_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        let t = parnote_walletd::tor::arti::ArtiTransport::new(l.arti_state(), l.arti_cache())
            .map_err(|e| e.to_string())?;
        Ok(Some(Arc::new(t)))
    }
    #[cfg(not(feature = "tor-arti"))]
    {
        let _ = (l, ensure_private_dir);
        Ok(None)
    }
}

/// The network-facing part of `serve`'s command line, applied to the policy:
/// `--network` overrides the policy's network; `--allow-devnet-https-over-tor`
/// is a usage error unless the result is Devnet; node URLs override the
/// policy's. Returns the gate policy after full validation.
fn apply_net_args(
    policy: &mut Policy,
    network: Option<String>,
    allow_https: bool,
    node_a: Option<String>,
    node_b: Option<String>,
) -> Result<NetPolicy, Failure> {
    if let Some(n) = network {
        policy.network = match n.as_str() {
            "devnet" => Network::Devnet,
            "mainnet" => Network::Mainnet,
            other => return Err(Failure::Usage(format!("--network must be devnet or mainnet, not {other}"))),
        };
    }
    if allow_https && policy.network != Network::Devnet {
        return Err(Failure::Usage("--allow-devnet-https-over-tor is valid only with --network devnet".into()));
    }
    if node_a.is_some() {
        policy.zephyr_node_a = node_a;
    }
    if node_b.is_some() {
        policy.zephyr_node_b = node_b;
    }
    let net = if allow_https { NetPolicy::DevnetHttpsOverTor } else { NetPolicy::OnionOnly };
    policy.apply_devnet_defaults(net);
    policy.validate_with(net).map_err(Failure::Runtime)?;
    Ok(net)
}

#[cfg(any(unix, windows))]
fn cmd_serve(mut a: Args) -> Result<(), Failure> {
    let l = layout(&mut a)?;
    let config = a.value("--config")?;
    let confirmer_kind = a.value("--confirmer")?.unwrap_or_else(|| "tty".into());
    let hook = a.value("--confirm-hook")?;
    let unlock_tty = a.flag("--unlock-tty");
    let pf = a.value("--passphrase-file")?;
    let no_tor = a.flag("--no-tor");
    let network = a.value("--network")?;
    let allow_https = a.flag("--allow-devnet-https-over-tor");
    let node_a = a.value("--zephyr-node-a")?;
    let node_b = a.value("--zephyr-node-b")?;
    a.done()?;
    if unlock_tty && pf.is_some() {
        return Err(Failure::Usage("--unlock-tty and --passphrase-file are exclusive".into()));
    }
    // The data root first, private, before anything is read or created.
    ensure_private_dir(&l.root).map_err(|e| format!("{}: {e}", l.root.display()))?;

    let default_cfg = l.walletd_dir().join("walletd.json");
    let mut policy = match config.map(PathBuf::from).or_else(|| default_cfg.exists().then_some(default_cfg)) {
        Some(p) => Policy::load(&p)?,
        None => Policy::default(),
    };
    let net_policy = apply_net_args(&mut policy, network, allow_https, node_a, node_b)?;

    let ks = match KeystoreFile::load(&l.keystore()) {
        Ok(k) => Some(k),
        Err(_) if !l.keystore().exists() => None,
        Err(e) => return Err(e.to_string().into()),
    };
    let keys = match (&ks, unlock_tty, &pf) {
        (Some(k), true, _) => Some(k.unlock(&read_passphrase_tty("walletd passphrase: ")?).map_err(|e| e.to_string())?),
        (Some(k), false, Some(p)) => Some(k.unlock(&read_passphrase_file(Path::new(p))?).map_err(|e| e.to_string())?),
        (None, true, _) | (None, false, Some(_)) => {
            return Err(String::from("no keystore: run `parnote-walletd init` first").into());
        }
        _ => None,
    };

    let confirmer: Arc<dyn Confirmer> = match confirmer_kind.as_str() {
        "tty" => Arc::new(TtyConfirmer::open().map_err(|e| format!("tty confirmer: {e}"))?),
        "hook" => Arc::new(match hook {
            Some(p) => HookConfirmer { program: PathBuf::from(p), args: vec!["confirm".into()] },
            None => HookConfirmer::self_dialog().map_err(|e| e.to_string())?,
        }),
        "none" => Arc::new(NoConfirmer),
        other => return Err(Failure::Usage(format!("unknown confirmer {other}"))),
    };

    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let net = NetMonitor::with_policy(tor_transport(&l, no_tor)?, clock.clone(), net_policy, Arc::new(RustlsWrap));
    net.on_change(|s| log(json!({"event": "net.state", "net": s.to_json()})));
    let makers = policy.maker_endpoints(net_policy)?;
    let maker_bases = makers.iter().map(|(k, e)| (k.clone(), e.url())).collect();
    let quotes = Arc::new(MakerHttpQuoteSource::new(net.clone(), makers));
    let node_eps = policy.node_endpoints(net_policy)?;
    let (nodes, node_urls): (Arc<dyn NodePair>, Value) = match &node_eps {
        Some((na, nb)) => {
            let urls = json!({"a": na.url(), "b": nb.url()});
            (Arc::new(HttpNodePair::new(net.clone(), na.clone(), nb.clone())), urls)
        }
        None => (Arc::new(UnconfiguredNodes), Value::Null),
    };

    // The executor's transport: Tor, plus the operator's loopback wallet RPCs.
    let http = HttpClient::new(net.clone());
    let creds = match &policy.zephyr_wallet_rpc_login {
        Some(c) => Some(Credentials::parse(c.expose()).map_err(Failure::Runtime)?),
        None => None,
    };
    let zephyr: Option<Arc<dyn ZephyrWalletBackend>> =
        match (&policy.zephyr_wallet_rpc, &policy.zephyr_ephemeral_wallet_rpc, &node_eps) {
            (Some(w), Some(e), Some((na, nb))) => {
                for (u, lo) in [(w, false), (e, true)] {
                    if let Some(port) = wallet_rpc_target(u, lo).map_err(Failure::Runtime)? {
                        http.allow_loopback(port, creds.clone());
                    }
                }
                let cfg = ZephyrRpcConfig {
                    daemon_url: na.url(),
                    second_daemon_url: nb.url(),
                    wallet_rpc_url: w.trim_end_matches('/').to_owned(),
                    ephemeral_wallet_rpc_url: e.trim_end_matches('/').to_owned(),
                };
                // One chain per instance: monero-wallet-rpc (XMR) or zephyr-wallet-rpc (four assets).
                let assets: &'static [&'static str] = match policy.target_chain {
                    TargetChain::Monero => &zephyr::MONERO_ASSETS,
                    TargetChain::Zephyr => &zephyr::ZEPHYR_ASSETS,
                };
                Some(Arc::new(ZephyrRpcBackend::new_for(http.clone(), cfg, assets).map_err(Failure::Runtime)?))
            }
            (Some(_), _, None) => {
                return Err(Failure::Runtime("zephyr_wallet_rpc needs Zephyr Node A and Node B".into()));
            }
            // The embedded wallet is Zephyr-only; a Monero instance fails closed.
            (None, _, Some(_)) if policy.target_chain == TargetChain::Monero => {
                return Err(Failure::Runtime(
                    "target_chain monero needs monero-wallet-rpc (no embedded wallet)".into(),
                ));
            }
            // The default: the embedded pure-Rust wallet, both nodes over Tor.
            (None, _, Some((na, nb))) => {
                let dir = zephyr_embedded::data_dir(&l.walletd_dir());
                ensure_private_dir(&l.walletd_dir()).map_err(|e| format!("{}: {e}", l.walletd_dir().display()))?;
                Some(Arc::new(
                    EmbeddedZephyrBackend::over_tor(
                        http.clone(),
                        &na.url(),
                        &nb.url(),
                        policy.max_node_height_skew,
                        dir.clone(),
                        policy.zephyr_restore_height,
                    )
                    .map_err(|e| format!("{}: {e}", dir.display()))?,
                ))
            }
            _ => None,
        };
    let swaps = l.swaps();
    ensure_private_dir(&l.walletd_dir()).map_err(|e| format!("{}: {e}", l.walletd_dir().display()))?;
    ensure_private_dir(&swaps).map_err(|e| format!("{}: {e}", swaps.display()))?;
    ensure_private_dir(&l.receipts()).map_err(|e| format!("{}: {e}", l.receipts().display()))?;
    let engine: Arc<dyn SwapEngine> = Arc::new(FfiSwapEngine::new(
        http.clone(),
        zephyr.clone(),
        EngineConfig {
            network: policy.network,
            solana_rpc: policy.solana_rpc.clone(),
            makers: maker_bases,
            swaps_dir: swaps.clone(),
            step_interval: std::time::Duration::from_secs(policy.swap_step_interval_s),
        },
        Arc::new(FileWalStore::new(swaps)),
    ));
    let telemetry = Arc::new(Telemetry::new(
        http,
        clock.clone(),
        node_eps.clone(),
        policy.mirror_url.clone(),
        policy.maker_endpoints(net_policy)?.into_iter().map(|(k, e)| (k, e.url())).collect(),
        policy.default_maker.clone(),
        policy.served_assets.clone(),
        policy.max_node_height_skew,
    ));
    let device_pubkey = ks.as_ref().and_then(|k| k.device_pubkey().ok());
    let network = policy.network.as_str();
    let operators = {
        let mut o: Vec<&str> = policy.solana_rpc.iter().map(|e| e.operator_id.as_str()).collect();
        o.sort_unstable();
        o.dedup();
        o.len()
    };
    let startup = json!({
        "default_maker": policy.default_maker,
        "solana_rpc_operators": operators,
        "zephyr_backend": zephyr.as_ref().map(|z| z.name()),
        "mirror": policy.mirror_url,
    });
    let daemon = Daemon::new(Deps {
        policy,
        clock,
        net: net.clone(),
        quotes,
        nodes,
        device_pubkey,
        confirmer: confirmer.name(),
        telemetry: Some(telemetry),
        engine: Some(engine),
        zephyr,
        receipts_dir: Some(l.receipts()),
    });
    if let Some(k) = keys {
        daemon.unlock(k);
    }
    // The local endpoint: the `0600` Unix socket, or the user-only pipe.
    #[cfg(unix)]
    let (listener, endpoint, expected) = (
        parnote_walletd::transport::unix::bind(&l.socket()).map_err(|e| format!("{}: {e}", l.socket().display()))?,
        l.socket(),
        parnote_walletd::transport::unix::expected_user(),
    );
    #[cfg(windows)]
    let (listener, endpoint, expected) = {
        use parnote_walletd::transport::{PeerUser, windows};
        let expected = windows::expected_user().map_err(|e| Failure::Runtime(e.to_string()))?;
        let PeerUser::Sid(sid) = &expected else {
            return Err(Failure::Runtime("no user SID".into()));
        };
        let listener = windows::bind(sid).map_err(|e| format!("walletd pipe: {e}"))?;
        let endpoint = PathBuf::from(listener.name());
        (listener, endpoint, expected)
    };
    net.start();
    daemon.spawn_sweeper().map_err(|e| e.to_string())?;
    daemon.spawn_executor().map_err(|e| e.to_string())?;
    confirmer::spawn_worker(daemon.clone(), confirmer).map_err(|e| e.to_string())?;
    log(json!({
        "event": "serving",
        "socket": endpoint.display().to_string(),
        "network": network,
        "net_policy": net_policy.as_str(),
        "zephyr_nodes": node_urls,
        "executor": startup,
        "locked": daemon.is_locked(),
        "tor": net.snapshot().to_json(),
    }));
    let server = parnote_walletd::server::Server::new(listener, endpoint, daemon, expected, Arc::new(log));
    server.serve().map_err(|e| Failure::Runtime(e.to_string()))
}

#[cfg(not(any(unix, windows)))]
fn cmd_serve(_a: Args) -> Result<(), Failure> {
    Err(Failure::Runtime("walletd has no local IPC endpoint on this platform".into()))
}

/// `verify-receipt`: `Ok(0)` only for a receipt signed by the pinned key,
/// `Ok(3)` for an invalid one, `Ok(4)` for a self-consistent receipt whose
/// signer is not trusted (only with `--allow-self-signed`).
fn cmd_verify(mut a: Args) -> Result<u8, Failure> {
    let pubkey = a.value("--pubkey")?;
    let allow_self = a.flag("--allow-self-signed");
    if a.rest.is_empty() || a.rest[0].starts_with("--") {
        return Err(Failure::Usage("verify-receipt needs FILE".into()));
    }
    let file = a.rest.remove(0);
    a.done()?;
    if pubkey.is_some() && allow_self {
        return Err(Failure::Usage("--pubkey and --allow-self-signed are exclusive".into()));
    }
    if pubkey.is_none() && !allow_self {
        return Err(Failure::Usage(
            "verify-receipt needs --pubkey HEX (the device key pinned at pairing); --allow-self-signed checks only that the receipt is self-consistent".into(),
        ));
    }
    let pinned = match pubkey {
        Some(h) => {
            let b: [u8; 32] = parnote_sdk_core::hex::decode_n(&h)
                .map_err(|_| Failure::Usage("--pubkey must be 64 hex characters".into()))?;
            Some(
                ed25519_dalek::VerifyingKey::from_bytes(&b)
                    .map_err(|_| Failure::Usage("--pubkey is not an Ed25519 key".into()))?,
            )
        }
        None => None,
    };
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?;
    let (v, code) = verify_report(&text, pinned.as_ref());
    println!("{v}");
    Ok(code)
}

/// The JSON report and exit code of `verify-receipt`.
fn verify_report(text: &str, pinned: Option<&ed25519_dalek::VerifyingKey>) -> (Value, u8) {
    match receipt::verify(text, pinned) {
        Ok(r) => {
            let trusted = pinned.is_some();
            let v = json!({
                "valid": trusted,
                "signature_valid": true,
                "trusted_key_verified": trusted,
                "pinned": trusted,
                "swap_id": r.swap_id,
                "summary_digest": r.summary_digest,
                "outcome": r.outcome,
            });
            (v, if trusted { 0 } else { 4 })
        }
        Err(e) => (
            json!({"valid": false, "signature_valid": false, "trusted_key_verified": false,
                   "pinned": pinned.is_some(), "error": format!("{e:?}")}),
            3,
        ),
    }
}

fn main() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    harden_and_log();
    let cmd = argv.remove(0);
    let args = Args { rest: argv };
    let r: Result<u8, Failure> = match cmd.as_str() {
        "init" => cmd_init(args).map(|_| 0u8),
        "serve" => cmd_serve(args).map(|_| 0u8),
        "confirm" => return ExitCode::from(confirmer::hook_main(SystemClock.now_ms()).clamp(0, 255) as u8),
        "verify-receipt" => cmd_verify(args),
        "version" | "--version" => match args.done() {
            Ok(()) => {
                println!("parnote-walletd {}", env!("CARGO_PKG_VERSION"));
                Ok(0)
            }
            Err(e) => Err(e),
        },
        other => Err(Failure::Usage(format!("unknown command {other}"))),
    };
    exit_code(r)
}

/// Maps a command result to the process exit code (`2` for every usage
/// error, `1` for runtime failures).
fn exit_code(r: Result<u8, Failure>) -> ExitCode {
    match r {
        Ok(code) => ExitCode::from(code),
        Err(Failure::Usage(e)) => {
            log(json!({"event": "usage", "error": e}));
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(Failure::Runtime(e)) => {
            log(json!({"event": "fatal", "error": e}));
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devnet_https_flag_is_a_usage_error_off_devnet() {
        let mut p = Policy::default();
        assert!(matches!(apply_net_args(&mut p, Some("mainnet".into()), true, None, None), Err(Failure::Usage(_))));
        let mut p = Policy { network: Network::Mainnet, ..Policy::default() };
        assert!(matches!(apply_net_args(&mut p, None, true, None, None), Err(Failure::Usage(_))));
        let mut p = Policy::default();
        assert!(matches!(apply_net_args(&mut p, Some("testnet".into()), false, None, None), Err(Failure::Usage(_))));
    }

    #[test]
    fn devnet_https_flag_brings_the_default_nodes() {
        let mut p = Policy { network: Network::Mainnet, ..Policy::default() };
        let n = apply_net_args(&mut p, Some("devnet".into()), true, None, None).ok().unwrap();
        assert_eq!(n, NetPolicy::DevnetHttpsOverTor);
        let (a, b) = p.node_endpoints(n).unwrap().unwrap();
        assert_eq!(
            (a.url().as_str(), b.url().as_str()),
            ("https://zph-dev.parnote.org", "https://zph-dev-b.parnote.org")
        );
        // Without the flag an https node is refused at startup (runtime error).
        let mut p = Policy::default();
        let r = apply_net_args(
            &mut p,
            None,
            false,
            Some("https://zph-dev.parnote.org".into()),
            Some("https://zph-dev-b.parnote.org".into()),
        );
        assert!(matches!(r, Err(Failure::Runtime(_))));
        // CLI node URLs override the policy file.
        let mut p = Policy { zephyr_node_a: Some("http://x.onion".into()), ..Policy::default() };
        let onion = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
        let n =
            apply_net_args(&mut p, None, false, Some(format!("http://{onion}:1")), Some(format!("http://{onion}:2")))
                .ok()
                .unwrap();
        assert_eq!(p.node_endpoints(n).unwrap().unwrap().0.port, 1);
    }

    fn args(v: &[&str]) -> Args {
        Args { rest: v.iter().map(|s| s.to_string()).collect() }
    }

    #[test]
    fn every_usage_error_is_exit_code_2() {
        assert!(matches!(cmd_verify(args(&[])), Err(Failure::Usage(_))));
        assert!(matches!(cmd_verify(args(&["--pubkey"])), Err(Failure::Usage(_))));
        assert!(matches!(cmd_verify(args(&["f.json", "--pubkey", "zz"])), Err(Failure::Usage(_))));
        assert!(matches!(cmd_verify(args(&["f.json", "extra"])), Err(Failure::Usage(_))));
        // Without a pinned key (or the explicit opt-in) there is nothing to
        // verify against: a usage error, never `valid` with exit 0.
        assert!(matches!(cmd_verify(args(&["f.json"])), Err(Failure::Usage(_))));
        let k = "11".repeat(32);
        assert!(matches!(cmd_verify(args(&["f.json", "--pubkey", &k, "--allow-self-signed"])), Err(Failure::Usage(_))));
        assert!(matches!(cmd_init(args(&["--data-dir"])), Err(Failure::Usage(_))));
        assert!(matches!(cmd_init(args(&["--data-dir", "/nonexistent", "--bogus"])), Err(Failure::Usage(_))));
        #[cfg(unix)]
        {
            assert!(matches!(cmd_serve(args(&["--data-dir", "/nonexistent", "--bogus"])), Err(Failure::Usage(_))));
            assert!(matches!(cmd_serve(args(&["--network"])), Err(Failure::Usage(_))));
        }
        // A missing file is a runtime failure, not a usage error.
        assert!(matches!(
            cmd_verify(args(&["/nonexistent/receipt.json", "--allow-self-signed"])),
            Err(Failure::Runtime(_))
        ));
        assert_eq!(exit_code(Err(Failure::Usage("x".into()))), ExitCode::from(2));
        assert_eq!(exit_code(Err(Failure::Runtime("x".into()))), ExitCode::from(1));
        assert_eq!(exit_code(Ok(3)), ExitCode::from(3));
    }

    fn signed(seed: u8, outcome: &str) -> (String, ed25519_dalek::VerifyingKey) {
        let k = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let mut r = parnote_walletd::receipt::OriginReceipt {
            swap_id: "ab".repeat(32),
            network: "devnet".into(),
            created_at_ms: 1,
            quote_id: "a0".repeat(16),
            maker_key: "4Ss5JMkXAD9Z7cktFEdrqeMuT6jGMF1pVozTyPHZ6zT4".into(),
            maker_announcement_hash: "11".repeat(32),
            maker_announcement_sig: "22".repeat(64),
            terms_hash: "ab".repeat(32),
            escrow_pda: None,
            solana: Default::default(),
            zephyr: Default::default(),
            node_a: parnote_walletd::receipt::NodeView { height: 1, top_hash: "55".repeat(32) },
            node_b: parnote_walletd::receipt::NodeView { height: 1, top_hash: "55".repeat(32) },
            summary_digest: "cd".repeat(32),
            outcome: String::new(),
        };
        r.outcome = outcome.into();
        let s = receipt::sign(r, &k).unwrap();
        (s.to_json().to_string(), k.verifying_key())
    }

    #[test]
    fn verify_receipt_needs_the_pinned_key_for_exit_0() {
        let (text, device) = signed(1, "refunded");
        let (forged, _) = signed(2, "completed");
        // Matching pinned key: valid, exit 0, outcome under the signature.
        let (v, code) = verify_report(&text, Some(&device));
        assert_eq!((code, v["valid"].as_bool(), v["trusted_key_verified"].as_bool()), (0, Some(true), Some(true)));
        assert_eq!(v["outcome"], "refunded");
        // A self-signed forgery against the pinned key: invalid, exit 3.
        let (v, code) = verify_report(&forged, Some(&device));
        assert_eq!((code, v["valid"].as_bool(), v["error"].as_str()), (3, Some(false), Some("UnexpectedSigner")));
        // --allow-self-signed: self-consistent, but never valid nor exit 0.
        let (v, code) = verify_report(&forged, None);
        assert_eq!(
            (code, v["valid"].as_bool(), v["signature_valid"].as_bool(), v["trusted_key_verified"].as_bool()),
            (4, Some(false), Some(true), Some(false))
        );
        // A tampered outcome breaks the signature.
        let tampered = text.replace("refunded", "completed");
        assert_eq!(verify_report(&tampered, Some(&device)).1, 3);
        // End to end through the command, with files on disk.
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("r.json");
        std::fs::write(&f, &text).unwrap();
        let fs = f.display().to_string();
        let pk = parnote_sdk_core::hex::encode(device.as_bytes());
        assert_eq!(cmd_verify(args(&[&fs, "--pubkey", &pk])).ok(), Some(0));
        let other =
            parnote_sdk_core::hex::encode(ed25519_dalek::SigningKey::from_bytes(&[3; 32]).verifying_key().as_bytes());
        assert_eq!(cmd_verify(args(&[&fs, "--pubkey", &other])).ok(), Some(3));
        assert_eq!(cmd_verify(args(&[&fs, "--allow-self-signed"])).ok(), Some(4));
    }

    #[cfg(unix)]
    #[test]
    fn passphrase_file_and_policy_refuse_symlinks_and_loose_modes() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let pass = t.path().join("pass");
        std::fs::write(&pass, b"hunter2\n").unwrap();
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(&**read_passphrase_file(&pass).unwrap(), b"hunter2");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_passphrase_file(&pass).unwrap_err().contains("chmod 600"));
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = t.path().join("pass-link");
        std::os::unix::fs::symlink(&pass, &link).unwrap();
        assert!(read_passphrase_file(&link).unwrap_err().contains("symlink"));

        let cfg = t.path().join("walletd.json");
        std::fs::write(&cfg, b"{}").unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Policy::load(&cfg).is_ok());
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(Policy::load(&cfg).unwrap_err().contains("chmod 600"));
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
        let cfg_link = t.path().join("walletd-link.json");
        std::os::unix::fs::symlink(&cfg, &cfg_link).unwrap();
        assert!(Policy::load(&cfg_link).unwrap_err().contains("symlink"));
        std::fs::write(&cfg, vec![b' '; 70_000]).unwrap();
        assert!(Policy::load(&cfg).is_err());
    }

    #[test]
    fn terminal_passphrases_are_read_byte_by_byte() {
        let mut c = std::io::Cursor::new(b"secret\r\nrest".to_vec());
        assert_eq!(&**read_secret_line(&mut c).unwrap(), b"secret");
        // Only the first line was consumed.
        assert_eq!(c.position(), 8);
        assert!(read_secret_line(&mut std::io::Cursor::new(b"\n".to_vec())).is_err());
        let long = vec![b'a'; MAX_TTY_PASSPHRASE + 1];
        assert!(read_secret_line(&mut std::io::Cursor::new(long)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_makes_the_process_undumpable_without_core_files() {
        assert_eq!(harden_process(), Vec::<HardeningFailure>::new(), "every hardening step succeeds");
        assert_eq!(nix::sys::prctl::get_dumpable().ok(), Some(false));
        let (soft, hard) = nix::sys::resource::getrlimit(nix::sys::resource::Resource::RLIMIT_CORE).unwrap();
        assert_eq!((soft, hard), (0, 0));
    }

    #[test]
    fn hardening_failures_are_reported_never_dropped() {
        let mut failed = Vec::new();
        hardening_step(&mut failed, "ok", Ok::<(), String>(()));
        hardening_step(&mut failed, "denied", Err("EPERM"));
        assert_eq!(failed, vec![("denied", "EPERM".to_owned())]);
    }

    #[test]
    fn init_makes_the_data_root_private_first() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("parnote");
        let missing = t.path().join("no-such-passphrase-file").display().to_string();
        // The root is created 0700 before anything else (the passphrase file
        // is then missing: a runtime failure after the root exists).
        let r = cmd_init(args(&["--data-dir", &root.display().to_string(), "--passphrase-file", &missing]));
        assert!(matches!(r, Err(Failure::Runtime(_))));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&root).unwrap().permissions().mode() & 0o777, 0o700);
            // A loose root is refused, never silently repaired.
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
            let r = cmd_init(args(&["--data-dir", &root.display().to_string(), "--passphrase-file", &missing]));
            match r {
                Err(Failure::Runtime(e)) => assert!(e.contains("0700"), "{e}"),
                _ => panic!("loose root accepted"),
            }
            assert_eq!(std::fs::metadata(&root).unwrap().permissions().mode() & 0o777, 0o755);
        }
    }
}
