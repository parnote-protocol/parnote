// SPDX-License-Identifier: MIT OR Apache-2.0

//! `parnote-vk-check [--vk PATH] [--r1cs PATH] [--no-hash-pin]`
//!
//! Defaults: `../keys/devnet_test_only/verification_key.json` and
//! `../build/transact.r1cs` relative to this crate. Prints one PASS or FAIL
//! line per check and exits non-zero if any check failed.

use std::path::PathBuf;
use std::process::ExitCode;

use parnote_vk_check::{Finding, all_ok, check_r1cs, check_vk};

fn main() -> ExitCode {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut vk_path = root.join("../keys/devnet_test_only/verification_key.json");
    let mut r1cs_path = root.join("../build/transact.r1cs");
    let mut pin_hash = true;

    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--vk" => vk_path = args.next().map(PathBuf::from).unwrap_or(vk_path),
            "--r1cs" => r1cs_path = args.next().map(PathBuf::from).unwrap_or(r1cs_path),
            "--no-hash-pin" => pin_hash = false,
            other => {
                eprintln!("FAIL: unknown argument {other}");
                return ExitCode::from(2);
            }
        }
    }

    let mut findings: Vec<Finding> = Vec::new();
    let mut ic_len = None;
    match std::fs::read_to_string(&vk_path) {
        Ok(json) => {
            ic_len = serde_json::from_str::<serde_json::Value>(&json)
                .ok()
                .and_then(|v| v["IC"].as_array().map(Vec::len));
            findings.extend(check_vk(&json));
        }
        Err(e) => findings.push(Finding {
            ok: false,
            what: format!("read verifying key {} ({e})", vk_path.display()),
        }),
    }
    match std::fs::read(&r1cs_path) {
        Ok(bytes) => findings.extend(check_r1cs(&bytes, ic_len, pin_hash)),
        Err(e) => findings.push(Finding {
            ok: false,
            what: format!("read r1cs {} ({e}); run scripts/build.sh first", r1cs_path.display()),
        }),
    }

    for f in &findings {
        println!("{}: {}", if f.ok { "PASS" } else { "FAIL" }, f.what);
    }
    if all_ok(&findings) {
        println!("OK: verifying key non-degenerate (8 of 8 IC points) and constraint budget met");
        ExitCode::SUCCESS
    } else {
        println!("FAIL: vk-check gate failed");
        ExitCode::FAILURE
    }
}
