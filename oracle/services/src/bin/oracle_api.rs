// SPDX-License-Identifier: AGPL-3.0-or-later
//! Keyless, read-only, signature-verifying `oracle-api` HTTP server binary (`O-14`).
//!
//! Holds ZERO private keys. Periodically scans `<signed_snapshots_dir>`, verifies
//! every snapshot via `parnote_oracle_verify::snapshot::verify_snapshot_raw` +
//! monotonic sequence/hash-chain linkage, and serves `GET /latest`,
//! `GET /snapshot/{seq}`, and `GET /health` with CORS and `X-Content-Type-Options: nosniff`.

use std::{
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, RwLock},
    thread,
    time::Duration,
};

use parnote_oracle_services::api::{OracleApiServer, SnapshotStore};
use parnote_oracle_verify::snapshot::{OracleEnv, VerificationPolicy};

fn print_usage() {
    eprintln!(
        "usage: oracle-api <bind_addr> <signed_snapshots_dir> <dev|prod> [--override-root <B58>] [--override-genesis <B58>] [--reload-secs <N>]\n\
         Keyless read-only HTTP server serving verified /latest, /snapshot/{{seq}}, and /health."
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let mut positional: Vec<String> = Vec::new();
    let mut override_root: Option<String> = None;
    let mut override_genesis: Option<String> = None;
    let mut reload_secs: u64 = 5;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--override-root" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --override-root requires a base58 pubkey");
                    return ExitCode::from(2);
                };
                override_root = Some(v.clone());
                i += 2;
            }
            "--override-genesis" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --override-genesis requires a base58 genesis hash");
                    return ExitCode::from(2);
                };
                override_genesis = Some(v.clone());
                i += 2;
            }
            "--reload-secs" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --reload-secs requires a positive integer");
                    return ExitCode::from(2);
                };
                match v.parse::<u64>() {
                    Ok(n) if n > 0 => reload_secs = n,
                    _ => {
                        eprintln!("error: invalid --reload-secs '{v}'");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            other if other.starts_with('-') => {
                eprintln!("error: unknown flag '{other}'");
                return ExitCode::from(2);
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }

    if positional.len() != 3 {
        eprintln!("error: expected <bind_addr> <signed_snapshots_dir> <dev|prod>");
        return ExitCode::from(2);
    }

    let bind_addr = positional[0].clone();
    let snap_dir = PathBuf::from(&positional[1]);
    let env = match positional[2].as_str() {
        "dev" => OracleEnv::Dev,
        "prod" => OracleEnv::Prod,
        other => {
            eprintln!("error: invalid env '{other}' (expected dev or prod)");
            return ExitCode::from(2);
        }
    };

    let mut policy = VerificationPolicy::pinned(env);
    if let Some(root) = override_root {
        match env {
            OracleEnv::Dev => policy.dev_root_pubkey_b58 = root,
            OracleEnv::Prod => policy.prod_root_pubkey_b58 = root,
        }
    }
    if let Some(genesis) = override_genesis {
        policy.expected_cluster_genesis_hash = genesis;
    }

    let store = Arc::new(RwLock::new(SnapshotStore::new()));
    let _server = match OracleApiServer::start_with_reloader(
        &bind_addr,
        Arc::clone(&store),
        snap_dir,
        policy,
        Duration::from_secs(reload_secs),
        None,
    ) {
        Ok(s) => {
            eprintln!(
                "oracle-api (keyless read-only verified) listening at {}",
                s.base_url()
            );
            s
        }
        Err(e) => {
            eprintln!("error starting oracle-api: {e}");
            return ExitCode::from(1);
        }
    };

    loop {
        thread::sleep(Duration::from_secs(60));
    }
}
