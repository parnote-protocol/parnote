// SPDX-License-Identifier: AGPL-3.0-or-later
//! Isolated `oracle-signer` binary: zero inbound network ports, reads unsigned
//! `parnote-oracle-v1` payload JSON on stdin, signs with the delegated online
//! key from `--delegated-key-file` (0600) and `--delegation-cert-file`, and
//! emits the signed envelope on stdout.

use std::{fs, io::Read, path::PathBuf, process::ExitCode};

use ed25519_dalek::SigningKey;
use parnote_oracle_services::signer::IsolatedOracleSigner;
use parnote_oracle_verify::{jcs::parse_integer_json, snapshot::OracleEnv};
use zeroize::Zeroizing;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        eprintln!(
            "usage: oracle-signer <dev|prod> <cluster_genesis_hash> <delegated_key_hex_file> <delegation_cert_json_file>\n\
             Reads unsigned parnote-oracle-v1 payload JSON from stdin and writes signed envelope to stdout.\n\
             Exposes zero inbound network ports."
        );
        return ExitCode::SUCCESS;
    }
    if args.len() != 5 {
        eprintln!("error: expected 4 positional arguments (run with --help)");
        return ExitCode::from(2);
    }
    let env = match args[1].as_str() {
        "dev" => OracleEnv::Dev,
        "prod" => OracleEnv::Prod,
        other => {
            eprintln!("error: invalid env '{other}' (expected dev or prod)");
            return ExitCode::from(2);
        }
    };
    let genesis = args[2].clone();
    let key_path = PathBuf::from(&args[3]);
    let cert_path = PathBuf::from(&args[4]);

    let key_hex = match fs::read_to_string(&key_path) {
        Ok(s) => Zeroizing::new(s.trim().to_string()),
        Err(e) => {
            eprintln!("error reading delegated key file: {e}");
            return ExitCode::from(1);
        }
    };
    let key_bytes = match hex::decode(key_hex.as_str()) {
        Ok(b) if b.len() == 32 => {
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&b);
            arr
        }
        _ => {
            eprintln!("error: delegated key file must contain 32-byte hex");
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

    let sk = SigningKey::from_bytes(&key_bytes);
    let mut signer = match IsolatedOracleSigner::new(sk, cert, env, genesis) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error initializing oracle-signer: {e}");
            return ExitCode::from(1);
        }
    };
    match signer.sign_snapshot(&payload) {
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
