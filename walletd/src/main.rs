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
//! parnote-walletd verify-receipt FILE [--pubkey HEX]
//! parnote-walletd version
//! ```
//!
//! Exit codes: `0` success, `1` runtime failure, `2` usage error (every
//! subcommand: unknown command or option, missing or malformed value), `3`
//! receipt verification failure.

#![forbid(unsafe_code)]

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use parnote_walletd::clock::{Clock, SystemClock};
use parnote_walletd::config::wallet_rpc_target;
use parnote_walletd::config::{Network, Policy};
use parnote_walletd::confirmer::{self, Confirmer, HookConfirmer, NoConfirmer, TtyConfirmer};
use parnote_walletd::daemon::{Daemon, Deps};
use parnote_walletd::engine::{EngineConfig, FfiSwapEngine};
use parnote_walletd::executor::SwapEngine;
use parnote_walletd::http::{Credentials, HttpClient};
use parnote_walletd::keystore::{KdfParams, KeystoreFile, UnlockedKeys};
use parnote_walletd::nodes::{HttpNodePair, NodePair, UnconfiguredNodes};
use parnote_walletd::paths::{Layout, ensure_private_dir};
use parnote_walletd::quote::MakerHttpQuoteSource;
use parnote_walletd::receipt;
use parnote_walletd::telemetry::Telemetry;
use parnote_walletd::tor::{NetMonitor, NetPolicy, RustlsWrap, TorTransport};
use parnote_walletd::wal::FileWalStore;
use parnote_walletd::zephyr::{ZephyrRpcBackend, ZephyrRpcConfig, ZephyrWalletBackend};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const USAGE: &str = "usage: parnote-walletd <init|serve|confirm|verify-receipt|version> [options]\n\
  init            [--data-dir DIR] [--passphrase-file FILE]\n\
  serve           [--data-dir DIR] [--config FILE] [--confirmer tty|hook|none] [--confirm-hook PATH]\n\
                  [--unlock-tty | --passphrase-file FILE] [--no-tor]\n\
                  [--network devnet|mainnet] [--allow-devnet-https-over-tor]\n\
                  [--zephyr-node-a URL] [--zephyr-node-b URL]\n\
  confirm         read one prompt on stdin, ask on the terminal, print one verdict\n\
  verify-receipt  FILE [--pubkey HEX]\n\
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

/// Reads a passphrase file that only its owner can read.
fn read_passphrase_file(p: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let md = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if md.permissions().mode() & 0o077 != 0 {
            return Err(format!("{} must not be readable by group or others (chmod 600)", p.display()));
        }
    }
    let mut b = Zeroizing::new(std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?);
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
    let mut line = Zeroizing::new(String::new());
    let r = std::io::BufReader::new(&tty).read_line(&mut line);
    let _ = tcsetattr(&tty, SetArg::TCSAFLUSH, &saved);
    r.map_err(|e| e.to_string())?;
    let t = line.trim_end_matches(['\n', '\r']);
    if t.is_empty() {
        return Err("empty passphrase".into());
    }
    Ok(Zeroizing::new(t.as_bytes().to_vec()))
}

#[cfg(not(unix))]
fn read_passphrase_tty(_prompt: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    Err("terminal passphrase entry is not available on this platform; use --passphrase-file".into())
}

fn cmd_init(mut a: Args) -> Result<(), Failure> {
    let l = layout(&mut a)?;
    let pf = a.value("--passphrase-file")?;
    a.done()?;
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

#[cfg(unix)]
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
        Some(c) => Some(Credentials::parse(c).map_err(Failure::Runtime)?),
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
                Some(Arc::new(ZephyrRpcBackend::new(http.clone(), cfg).map_err(Failure::Runtime)?))
            }
            (Some(_), _, None) => {
                return Err(Failure::Runtime("zephyr_wallet_rpc needs Zephyr Node A and Node B".into()));
            }
            _ => None,
        };
    let swaps = l.swaps();
    ensure_private_dir(&l.walletd_dir()).map_err(|e| format!("{}: {e}", l.walletd_dir().display()))?;
    ensure_private_dir(&swaps).map_err(|e| format!("{}: {e}", swaps.display()))?;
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
    });
    if let Some(k) = keys {
        daemon.unlock(k);
    }
    let listener =
        parnote_walletd::transport::unix::bind(&l.socket()).map_err(|e| format!("{}: {e}", l.socket().display()))?;
    net.start();
    daemon.spawn_sweeper().map_err(|e| e.to_string())?;
    daemon.spawn_executor().map_err(|e| e.to_string())?;
    confirmer::spawn_worker(daemon.clone(), confirmer).map_err(|e| e.to_string())?;
    log(json!({
        "event": "serving",
        "socket": l.socket().display().to_string(),
        "network": network,
        "net_policy": net_policy.as_str(),
        "zephyr_nodes": node_urls,
        "executor": startup,
        "locked": daemon.is_locked(),
        "tor": net.snapshot().to_json(),
    }));
    let server = parnote_walletd::server::Server::new(
        listener,
        l.socket(),
        daemon,
        parnote_walletd::transport::unix::expected_user(),
        Arc::new(log),
    );
    server.serve().map_err(|e| Failure::Runtime(e.to_string()))
}

#[cfg(not(unix))]
fn cmd_serve(_a: Args) -> Result<(), Failure> {
    parnote_walletd::transport::windows::bind("").map_err(|e| Failure::Runtime(e.to_string()))
}

fn cmd_verify(mut a: Args) -> Result<bool, Failure> {
    let pubkey = a.value("--pubkey")?;
    if a.rest.is_empty() || a.rest[0].starts_with("--") {
        return Err(Failure::Usage("verify-receipt needs FILE".into()));
    }
    let file = a.rest.remove(0);
    a.done()?;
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
    match receipt::verify(&text, pinned.as_ref()) {
        Ok(r) => {
            println!(
                "{}",
                json!({"valid": true, "pinned": pinned.is_some(), "swap_id": r.swap_id, "summary_digest": r.summary_digest})
            );
            Ok(true)
        }
        Err(e) => {
            println!("{}", json!({"valid": false, "error": format!("{e:?}")}));
            Ok(false)
        }
    }
}

fn main() -> ExitCode {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let cmd = argv.remove(0);
    let args = Args { rest: argv };
    let r: Result<u8, Failure> = match cmd.as_str() {
        "init" => cmd_init(args).map(|_| 0u8),
        "serve" => cmd_serve(args).map(|_| 0u8),
        "confirm" => return ExitCode::from(confirmer::hook_main(SystemClock.now_ms()).clamp(0, 255) as u8),
        "verify-receipt" => cmd_verify(args).map(|ok| if ok { 0 } else { 3 }),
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
        assert!(matches!(cmd_init(args(&["--data-dir"])), Err(Failure::Usage(_))));
        assert!(matches!(cmd_init(args(&["--data-dir", "/nonexistent", "--bogus"])), Err(Failure::Usage(_))));
        #[cfg(unix)]
        {
            assert!(matches!(cmd_serve(args(&["--data-dir", "/nonexistent", "--bogus"])), Err(Failure::Usage(_))));
            assert!(matches!(cmd_serve(args(&["--network"])), Err(Failure::Usage(_))));
        }
        // A missing file is a runtime failure, not a usage error.
        assert!(matches!(cmd_verify(args(&["/nonexistent/receipt.json"])), Err(Failure::Runtime(_))));
        assert_eq!(exit_code(Err(Failure::Usage("x".into()))), ExitCode::from(2));
        assert_eq!(exit_code(Err(Failure::Runtime("x".into()))), ExitCode::from(1));
        assert_eq!(exit_code(Ok(3)), ExitCode::from(3));
    }
}
