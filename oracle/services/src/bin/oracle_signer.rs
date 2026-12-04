// SPDX-License-Identifier: AGPL-3.0-or-later
//! Isolated stateful hardened `oracle-signer` binary (`O-03`, `O-12`, `M3-P1-03`).
//!
//! Security properties:
//! - Hardens process (`RLIMIT_CORE = 0`, `PR_SET_DUMPABLE = 0`) as the very first action.
//! - Zero inbound network ports.
//! - Strict owner-only (`0400`/`0600`) + `O_NOFOLLOW` regular-file delegated key read into `Zeroizing`.
//! - Persists `(last_sequence, last_payload_sha256)` per `key_id` in an atomic
//!   `0600` `O_NOFOLLOW` `fsync`ed state file across restarts.
//! - Enforces wall-clock freshness (`|timestamp - now_utc| <= 30s`), delegation
//!   validity window, `env`/genesis match, and checked TTL `180..=300s`.

use std::{fs, io::Read, path::PathBuf, process::ExitCode};

use parnote_oracle_services::signer::{
    IsolatedOracleSigner, current_utc_seconds, harden_signer_process,
    read_delegated_key_file_strict,
};
use parnote_oracle_verify::{jcs::parse_integer_json, snapshot::OracleEnv};

fn print_usage() {
    eprintln!(
        "usage: oracle-signer <dev|prod> <cluster_genesis_hash> <delegated_key_hex_file> <delegation_cert_json_file> <state_file> [--init-genesis] [--now-utc <EPOCH>]\n\
         Reads unsigned parnote-oracle-v1 payload JSON from stdin and writes signed envelope to stdout.\n\
         Exposes zero inbound network ports."
    );
}

fn main() -> ExitCode {
    if let Err(e) = harden_signer_process() {
        eprintln!("fatal: process hardening failed: {e}");
        return ExitCode::from(1);
    }

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let mut positional: Vec<String> = Vec::new();
    let mut allow_genesis_init = false;
    let mut now_override: Option<i64> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--init-genesis" => {
                allow_genesis_init = true;
                i += 1;
            }
            "--now-utc" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("error: --now-utc requires an integer epoch value");
                    return ExitCode::from(2);
                };
                match val.parse::<i64>() {
                    Ok(ts) => now_override = Some(ts),
                    Err(_) => {
                        eprintln!("error: invalid --now-utc value '{val}'");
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

    if positional.len() != 5 {
        eprintln!("error: expected 5 positional arguments (run with --help)");
        return ExitCode::from(2);
    }

    let env = match positional[0].as_str() {
        "dev" => OracleEnv::Dev,
        "prod" => OracleEnv::Prod,
        other => {
            eprintln!("error: invalid env '{other}' (expected dev or prod)");
            return ExitCode::from(2);
        }
    };
    let genesis = positional[1].clone();
    let key_path = PathBuf::from(&positional[2]);
    let cert_path = PathBuf::from(&positional[3]);
    let state_path = PathBuf::from(&positional[4]);

    let sk = match read_delegated_key_file_strict(&key_path) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error loading delegated key: {e}");
            return ExitCode::from(1);
        }
    };
    let cert_raw = match fs::read_to_string(&cert_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading delegation cert file: {e}");
            return ExitCode::from(1);
        }
    };
    let cert = match parse_integer_json(&cert_raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error parsing delegation cert JSON: {e}");
            return ExitCode::from(1);
        }
    };

    let mut stdin_raw = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut stdin_raw) {
        eprintln!("error reading payload from stdin: {e}");
        return ExitCode::from(1);
    }
    let payload = match parse_integer_json(&stdin_raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error parsing payload JSON: {e}");
            return ExitCode::from(1);
        }
    };

    let now_utc = match now_override {
        Some(ts) => ts,
        None => match current_utc_seconds() {
            Ok(ts) => ts,
            Err(e) => {
                eprintln!("error reading system clock: {e}");
                return ExitCode::from(1);
            }
        },
    };

    let mut signer = match IsolatedOracleSigner::open_persistent(
        sk,
        cert,
        env,
        genesis,
        state_path,
        allow_genesis_init,
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error initializing oracle-signer: {e}");
            return ExitCode::from(1);
        }
    };
    match signer.sign_snapshot_at(&payload, now_utc) {
        Ok((_sha, env_json)) => {
            println!("{}", serde_json::to_string_pretty(&env_json).unwrap());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error signing snapshot: {e}");
            ExitCode::from(1)
        }
    }
}
