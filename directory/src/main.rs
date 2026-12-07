// SPDX-License-Identifier: AGPL-3.0-or-later
//! Real `parnote-directory` CLI entrypoint (`D-06`, `M3-P2-01`).
//!
//! Subcommands:
//! - `parnote-directory run`: probes makers & mirrors (with optional `--anon-proxy`
//!   HTTP/Tor SOCKS5 egress + quorum `PoolState` RPC reads), deduplicates & signs
//!   both frozen rev-4 `parnote-registry.json` and `parnote-directory-ranking.json`
//!   using a persisted `0600` `fsync`ed sequence state file and pinned pubkey check.
//! - `parnote-directory probe`: keyless probing only, writing verified probe outputs
//!   to `--out-probed <PATH>` for transfer to an isolated offline/local signer.
//! - `parnote-directory sign`: isolated signing mode with zero network I/O, reading
//!   `--probed-file <PATH>` and emitting signed rev-4 registry + ranking files.

use std::{
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use parnote_directory::{
    prober::{
        IndicativeQuotePolicy, OperatorMirrorConfig, PoolStateRpc, ProbedMaker, ProbedMirror,
        UreqDirectoryTransport, UreqPoolStateRpc, fetch_quorum_pool_state, probe_maker,
        probe_mirror_with_quorum_refresh,
    },
    registry::{
        DirectoryEnv, IsolatedDirectorySigner, MAX_FRESHNESS_WINDOW_S,
        RECOMMENDED_RESIGN_CADENCE_S, atomic_write_0600_fsync, harden_directory_process,
        read_directory_key_file_strict,
    },
    rpc_auth::read_rpc_file,
};
use parnote_sdk_core::{
    mirror::registry::MakerAnnouncement, pins::ProgramPin, solana::pubkey::Pubkey,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PinConfigEntry {
    name: String,
    program_id: String,
    elf_len: u32,
    elf_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DirectoryConfigFile {
    cluster_genesis_hash: String,
    pool_program_id: String,
    escrow_program_id: String,
    deployer_fee_bps: u16,
    external_adapters_enabled: bool,
    /// Optional in the public config: keyed RPC URLs belong in a `0400` secret
    /// file passed via `--rpc-file` (`C-P1-01`, `C-P2-05`). `sign` never uses them.
    #[serde(default)]
    rpc_urls: Vec<String>,
    maker_endpoints: Vec<String>,
    mirrors: Vec<OperatorMirrorConfig>,
    pinned_programs: Vec<PinConfigEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProbedBundleFile {
    probed_at: i64,
    makers: Vec<ProbedMaker>,
    mirrors: Vec<ProbedMirror>,
}

fn print_usage() {
    println!(
        "parnote-directory 3.0.0\n\
         Anti-Sybil maker & mirror prober emitting frozen rev-4 parnote-registry.json (zero added fields)\n\
         and separate signed indicative ranking document.\n\
         Section 5.3 freshness window: {MAX_FRESHNESS_WINDOW_S}s (recommended re-sign cadence: {RECOMMENDED_RESIGN_CADENCE_S}s).\n\n\
         Subcommands:\n\
           parnote-directory run   --env <dev|prod> --config <JSON> --key-file <0400|0600> --state-file <0600> --out-registry <PATH> --out-ranking <PATH> [--rpc-file <PATH>] [--anon-proxy <URL>] [--expected-pubkey <B58>] [--ttl-s <1..=3600>] [--init-genesis] [--allow-private-urls]\n\
           parnote-directory probe --env <dev|prod> --config <JSON> --out-probed <PATH> [--rpc-file <PATH>] [--anon-proxy <URL>] [--allow-private-urls]\n\
           parnote-directory sign  --env <dev|prod> --config <JSON> --probed-file <PATH> --key-file <0400|0600> --state-file <0600> --out-registry <PATH> --out-ranking <PATH> [--expected-pubkey <B58>] [--ttl-s <1..=3600>] [--init-genesis]\n\n\
         --rpc-file <PATH>: one Solana RPC URL per line (blank and # comment lines skipped), read\n\
         in-process so keyed URLs never reach argv; replaces config rpc_urls. A URL may end with\n\
         #bearer=<token>: the fragment is never sent and the token travels only as an\n\
         Authorization: Bearer header. sign does not accept --rpc-file (zero network I/O)."
    );
}

fn now_utc_s() -> Result<i64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|e| format!("system clock error: {e}"))
}

fn parse_pins(entries: &[PinConfigEntry]) -> Result<Vec<(String, ProgramPin)>, String> {
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let program_id = Pubkey::from_base58(&e.program_id)
            .map_err(|err| format!("pin '{}' program_id: {err}", e.name))?;
        let sha_vec =
            hex::decode(&e.elf_sha256).map_err(|err| format!("pin '{}' sha256: {err}", e.name))?;
        let elf_sha256: [u8; 32] = sha_vec
            .try_into()
            .map_err(|_| format!("pin '{}' elf_sha256 must be 32 bytes", e.name))?;
        out.push((
            e.name.clone(),
            ProgramPin {
                program_id,
                elf_len: e.elf_len,
                elf_sha256,
            },
        ));
    }
    Ok(out)
}

fn run_probe(
    env: DirectoryEnv,
    cfg: &DirectoryConfigFile,
    anon_proxy: Option<&str>,
    allow_private_urls: bool,
    now_utc: i64,
) -> Result<ProbedBundleFile, String> {
    if cfg.rpc_urls.is_empty() {
        return Err(
            "no Solana RPC URLs configured: pass --rpc-file <PATH> (or set rpc_urls in the config)"
                .into(),
        );
    }
    let pool_id = Pubkey::from_base58(&cfg.pool_program_id)
        .map_err(|e| format!("invalid pool_program_id: {e}"))?;
    let escrow_id = Pubkey::from_base58(&cfg.escrow_program_id)
        .map_err(|e| format!("invalid escrow_program_id: {e}"))?;

    let rpc_clients: Vec<UreqPoolStateRpc> = cfg
        .rpc_urls
        .iter()
        .map(|u| UreqPoolStateRpc::new(u))
        .collect::<Result<_, _>>()?;
    let rpc_refs: Vec<&dyn PoolStateRpc> =
        rpc_clients.iter().map(|c| c as &dyn PoolStateRpc).collect();

    let transport = UreqDirectoryTransport::new_with_policy(
        anon_proxy,
        anon_proxy.is_some(),
        allow_private_urls,
    )?;
    let quote_policy = IndicativeQuotePolicy {
        expected_env: env.as_str().to_string(),
        expected_cluster_genesis_hash: cfg.cluster_genesis_hash.clone(),
        expected_escrow_program_id: escrow_id,
        expected_deployer_fee_bps: cfg.deployer_fee_bps,
        now_utc,
    };

    let mut makers = Vec::new();
    for ep in &cfg.maker_endpoints {
        match probe_maker(&transport, ep, &quote_policy, allow_private_urls) {
            Ok(pm) => makers.push(pm),
            Err(e) => eprintln!("warn: maker probe '{ep}' rejected: {e}"),
        }
    }

    // Fetch quorum PoolState right before probing mirrors (not before slow maker
    // probes) and tolerate normal pool activity via quorum refresh + short retry.
    let mut quorum_pool = fetch_quorum_pool_state(&rpc_refs, &pool_id)?;
    let mut mirrors = Vec::new();
    for mcfg in &cfg.mirrors {
        match probe_mirror_with_quorum_refresh(
            &transport,
            mcfg,
            &rpc_refs,
            &pool_id,
            &mut quorum_pool,
            now_utc,
            allow_private_urls,
            2,
            Duration::from_millis(500),
        ) {
            Ok(pm) => mirrors.push(pm),
            Err(e) => eprintln!("warn: mirror probe '{}' rejected: {e}", mcfg.id),
        }
    }

    Ok(ProbedBundleFile {
        probed_at: now_utc,
        makers,
        mirrors,
    })
}

const MAX_PROBED_FUTURE_SKEW_S: i64 = 60;

/// Enforces `--probed-file` freshness and re-verifies signed maker announcements
/// offline before `sign` commits them into a signed registry.
fn validate_probed_bundle(
    probed: &ProbedBundleFile,
    cfg: &DirectoryConfigFile,
    now_utc: i64,
    allow_private_urls: bool,
) -> Result<(), String> {
    if probed.probed_at > now_utc.saturating_add(MAX_PROBED_FUTURE_SKEW_S) {
        return Err(format!(
            "probed bundle timestamp {} is too far in the future relative to now_utc {now_utc}",
            probed.probed_at
        ));
    }
    let age = now_utc.saturating_sub(probed.probed_at);
    if age > MAX_FRESHNESS_WINDOW_S {
        return Err(format!(
            "probed bundle is stale ({age}s old > max {MAX_FRESHNESS_WINDOW_S}s)"
        ));
    }
    let escrow_id = Pubkey::from_base58(&cfg.escrow_program_id)
        .map_err(|e| format!("invalid escrow_program_id: {e}"))?;
    for pm in &probed.makers {
        if pm.probe_discriminating || !pm.healthy {
            continue;
        }
        let ann = MakerAnnouncement::verify_with(
            &pm.raw_announcement,
            &escrow_id,
            cfg.deployer_fee_bps,
            now_utc,
            allow_private_urls,
        )
        .map_err(|e| {
            format!(
                "probed maker '{}' announcement re-verify failed: {e}",
                pm.endpoint
            )
        })?;
        if ann.maker_key.to_base58() != pm.maker_key_b58 {
            return Err(format!(
                "probed maker '{}' maker_key_b58 does not match signed announcement",
                pm.endpoint
            ));
        }
        let norm_ep = pm
            .endpoint
            .trim()
            .trim_end_matches('/')
            .to_ascii_lowercase();
        if !ann
            .endpoints
            .iter()
            .any(|e| e.trim().trim_end_matches('/').to_ascii_lowercase() == norm_ep)
        {
            return Err(format!(
                "probed maker '{}' endpoint is not bound in signed announcement",
                pm.endpoint
            ));
        }
    }
    for m in &probed.mirrors {
        if m.checked_at > now_utc.saturating_add(MAX_PROBED_FUTURE_SKEW_S) {
            return Err(format!(
                "probed mirror '{}' checked_at {} is too far in the future",
                m.id, m.checked_at
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_sign(
    env: DirectoryEnv,
    cfg: &DirectoryConfigFile,
    probed: &ProbedBundleFile,
    key_path: &Path,
    state_path: PathBuf,
    expected_pubkey: Option<&Pubkey>,
    allow_genesis_init: bool,
    allow_private_urls: bool,
    ttl_s: i64,
    now_utc: i64,
    out_registry: &Path,
    out_ranking: &Path,
) -> Result<(), String> {
    validate_probed_bundle(probed, cfg, now_utc, allow_private_urls)?;
    let pins = parse_pins(&cfg.pinned_programs)?;
    let sk = read_directory_key_file_strict(key_path)?;
    let mut signer = IsolatedDirectorySigner::open_persistent(
        env,
        sk,
        expected_pubkey,
        state_path,
        allow_genesis_init,
    )?;
    let out = signer.build_and_sign(
        &probed.makers,
        &probed.mirrors,
        &pins,
        cfg.external_adapters_enabled,
        now_utc,
        ttl_s,
    )?;
    let reg_bytes = serde_json::to_vec_pretty(&out.registry_json)
        .map_err(|e| format!("serialize registry: {e}"))?;
    let rank_bytes = serde_json::to_vec_pretty(&out.ranking_json)
        .map_err(|e| format!("serialize ranking: {e}"))?;
    atomic_write_0600_fsync(out_registry, &reg_bytes)?;
    atomic_write_0600_fsync(out_ranking, &rank_bytes)?;
    eprintln!(
        "parnote-directory: published sequence={} makers={} mirrors={} registry_sha256={}",
        out.sequence, out.admitted_makers, out.admitted_mirrors, out.registry_sha256
    );
    Ok(())
}

/// Applies `--rpc-file` (`C-P2-05`): replaces `rpc_urls` for `run` and `probe`;
/// rejected for `sign`, which performs zero network I/O and must never be handed
/// keyed RPC URLs.
fn apply_rpc_file(
    subcmd: &str,
    cfg: &mut DirectoryConfigFile,
    rpc_file: Option<&Path>,
) -> Result<(), String> {
    let Some(path) = rpc_file else {
        return Ok(());
    };
    if subcmd == "sign" {
        return Err("--rpc-file is not accepted by sign (zero network I/O)".into());
    }
    cfg.rpc_urls = read_rpc_file(path)?;
    Ok(())
}

fn main() -> ExitCode {
    if let Err(e) = harden_directory_process() {
        eprintln!("fatal: process hardening failed: {e}");
        return ExitCode::from(1);
    }

    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 || args[1] == "--help" || args[1] == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }
    let subcmd = args[1].as_str();
    if !matches!(subcmd, "run" | "probe" | "sign") {
        eprintln!("error: unknown subcommand '{subcmd}' (expected run, probe, or sign)");
        return ExitCode::from(2);
    }
    if args.iter().skip(2).any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let mut env: Option<DirectoryEnv> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut key_path: Option<PathBuf> = None;
    let mut state_path: Option<PathBuf> = None;
    let mut probed_path: Option<PathBuf> = None;
    let mut out_probed: Option<PathBuf> = None;
    let mut out_registry: Option<PathBuf> = None;
    let mut out_ranking: Option<PathBuf> = None;
    let mut anon_proxy: Option<String> = None;
    let mut expected_pubkey: Option<Pubkey> = None;
    let mut ttl_s: i64 = RECOMMENDED_RESIGN_CADENCE_S;
    let mut allow_genesis_init = false;
    let mut allow_private_urls = false;
    let mut now_override: Option<i64> = None;
    let mut rpc_file: Option<PathBuf> = None;

    let mut i = 2usize;
    while i < args.len() {
        let next_val = |flag: &str, idx: usize| -> Result<String, ExitCode> {
            args.get(idx + 1).cloned().ok_or_else(|| {
                eprintln!("error: {flag} requires a value");
                ExitCode::from(2)
            })
        };
        match args[i].as_str() {
            "--env" => {
                let v = match next_val("--env", i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                env = match v.as_str() {
                    "dev" => Some(DirectoryEnv::Dev),
                    "prod" => Some(DirectoryEnv::Prod),
                    other => {
                        eprintln!("error: invalid --env '{other}'");
                        return ExitCode::from(2);
                    }
                };
                i += 2;
            }
            "--config" => {
                config_path = match next_val("--config", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--key-file" => {
                key_path = match next_val("--key-file", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--state-file" => {
                state_path = match next_val("--state-file", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--probed-file" => {
                probed_path = match next_val("--probed-file", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--out-probed" => {
                out_probed = match next_val("--out-probed", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--out-registry" => {
                out_registry = match next_val("--out-registry", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--out-ranking" => {
                out_ranking = match next_val("--out-ranking", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--rpc-file" => {
                rpc_file = match next_val("--rpc-file", i) {
                    Ok(v) => Some(PathBuf::from(v)),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--anon-proxy" => {
                anon_proxy = match next_val("--anon-proxy", i) {
                    Ok(v) => Some(v),
                    Err(c) => return c,
                };
                i += 2;
            }
            "--expected-pubkey" => {
                let v = match next_val("--expected-pubkey", i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                match Pubkey::from_base58(&v) {
                    Ok(pk) => expected_pubkey = Some(pk),
                    Err(e) => {
                        eprintln!("error: invalid --expected-pubkey '{v}': {e}");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--ttl-s" => {
                let v = match next_val("--ttl-s", i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                match v.parse::<i64>() {
                    Ok(n) => ttl_s = n,
                    Err(_) => {
                        eprintln!("error: invalid --ttl-s '{v}'");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--now-utc" => {
                let v = match next_val("--now-utc", i) {
                    Ok(v) => v,
                    Err(c) => return c,
                };
                match v.parse::<i64>() {
                    Ok(n) => now_override = Some(n),
                    Err(_) => {
                        eprintln!("error: invalid --now-utc '{v}'");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--init-genesis" => {
                allow_genesis_init = true;
                i += 1;
            }
            "--allow-private-urls" => {
                allow_private_urls = true;
                i += 1;
            }
            other => {
                eprintln!("error: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    let (Some(env), Some(cfg_path)) = (env, config_path) else {
        eprintln!("error: --env and --config are required");
        return ExitCode::from(2);
    };
    if env == DirectoryEnv::Prod && allow_private_urls {
        eprintln!("error: --allow-private-urls is forbidden in prod environment");
        return ExitCode::from(2);
    }

    let cfg_raw = match fs::read_to_string(&cfg_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading config {}: {e}", cfg_path.display());
            return ExitCode::from(1);
        }
    };
    let mut cfg: DirectoryConfigFile = match serde_json::from_str(&cfg_raw) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error parsing config {}: {e}", cfg_path.display());
            return ExitCode::from(1);
        }
    };
    match apply_rpc_file(subcmd, &mut cfg, rpc_file.as_deref()) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    }

    let now_utc = match now_override {
        Some(ts) => ts,
        None => match now_utc_s() {
            Ok(ts) => ts,
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
        },
    };

    let res = match subcmd {
        "probe" => {
            let Some(out_p) = out_probed else {
                eprintln!("error: probe requires --out-probed <PATH>");
                return ExitCode::from(2);
            };
            run_probe(
                env,
                &cfg,
                anon_proxy.as_deref(),
                allow_private_urls,
                now_utc,
            )
            .and_then(|bundle| {
                let bytes = serde_json::to_vec_pretty(&bundle)
                    .map_err(|e| format!("serialize probed bundle: {e}"))?;
                atomic_write_0600_fsync(&out_p, &bytes)
            })
        }
        "sign" => {
            let (Some(p_path), Some(k_path), Some(s_path), Some(o_reg), Some(o_rank)) =
                (probed_path, key_path, state_path, out_registry, out_ranking)
            else {
                eprintln!(
                    "error: sign requires --probed-file, --key-file, --state-file, --out-registry, and --out-ranking"
                );
                return ExitCode::from(2);
            };
            fs::read_to_string(&p_path)
                .map_err(|e| format!("read probed file {}: {e}", p_path.display()))
                .and_then(|raw| {
                    serde_json::from_str::<ProbedBundleFile>(&raw)
                        .map_err(|e| format!("parse probed file: {e}"))
                })
                .and_then(|bundle| {
                    run_sign(
                        env,
                        &cfg,
                        &bundle,
                        &k_path,
                        s_path,
                        expected_pubkey.as_ref(),
                        allow_genesis_init,
                        allow_private_urls,
                        ttl_s,
                        now_utc,
                        &o_reg,
                        &o_rank,
                    )
                })
        }
        "run" => {
            let (Some(k_path), Some(s_path), Some(o_reg), Some(o_rank)) =
                (key_path, state_path, out_registry, out_ranking)
            else {
                eprintln!(
                    "error: run requires --key-file, --state-file, --out-registry, and --out-ranking"
                );
                return ExitCode::from(2);
            };
            run_probe(
                env,
                &cfg,
                anon_proxy.as_deref(),
                allow_private_urls,
                now_utc,
            )
            .and_then(|bundle| {
                run_sign(
                    env,
                    &cfg,
                    &bundle,
                    &k_path,
                    s_path,
                    expected_pubkey.as_ref(),
                    allow_genesis_init,
                    allow_private_urls,
                    ttl_s,
                    now_utc,
                    &o_reg,
                    &o_rank,
                )
            })
        }
        _ => unreachable!(),
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public_cfg() -> DirectoryConfigFile {
        serde_json::from_str(
            r#"{"cluster_genesis_hash":"g","pool_program_id":"p","escrow_program_id":"e",
                "deployer_fee_bps":10,"external_adapters_enabled":false,
                "maker_endpoints":[],"mirrors":[],"pinned_programs":[]}"#,
        )
        .expect("public-only config without rpc_urls parses")
    }

    #[test]
    fn public_config_without_rpc_urls_parses() {
        assert!(public_cfg().rpc_urls.is_empty());
    }

    #[test]
    fn rpc_file_overrides_for_probe_and_is_rejected_for_sign() {
        let dir = std::env::temp_dir().join(format!("parnote-dir-rpcfile-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        let f = dir.join("rpcs");
        fs::write(
            &f,
            "# keyed\nhttps://a.example/a#bearer=secret-tok\nhttps://b.example\n",
        )
        .expect("write");
        let mut cfg = public_cfg();
        apply_rpc_file("probe", &mut cfg, Some(&f)).expect("probe");
        assert_eq!(cfg.rpc_urls.len(), 2);
        let mut cfg = public_cfg();
        let e = apply_rpc_file("sign", &mut cfg, Some(&f)).expect_err("sign");
        assert!(e.contains("sign") && !e.contains("secret-tok"));
        assert!(cfg.rpc_urls.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probe_fails_closed_without_rpc_urls() {
        let cfg = public_cfg();
        let Err(e) = run_probe(DirectoryEnv::Dev, &cfg, None, true, 0) else {
            panic!("must fail closed");
        };
        assert!(e.contains("--rpc-file"), "{e}");
    }
}
