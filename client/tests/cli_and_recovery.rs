// SPDX-License-Identifier: AGPL-3.0-or-later
//! Automated tests for `parnote-cli`, `parnote-recover`, `CLI-01` secret &
//! process hygiene, `ADR-004` subcommands, `ADR-005` memo default-ON / opt-out,
//! open-bounty (`bind=0`) vs sponsored (`bind=1`) relay examples, and
//! standalone seed-only recovery.

use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use parnote_cli::{
    adr004::{SPEND_AUTHORITY_WARNING, run_derive_from_external, run_derive_target_seed},
    hygiene::{WalletDirLock, read_secret_file_strict, write_secret_file_exclusive},
    ops::{
        RelayExampleMode, build_close_settled_state_tx, build_relay_example, build_swap_preview,
        inspect_origin_receipt_hex, plan_pool_action,
    },
    output::{CliExitCode, FundMoveGuards, check_secret_reveal},
    recover::{RecoveryConfig, build_recovery_endpoints, run_seed_only_recovery},
};
use parnote_ffi_common::{
    callbacks::{HostClockCallback, HostHttpTransportCallback},
    error::{CommonError, CommonResult},
    types::{CommonDevnetPinsConfig, CommonHttpHeader, CommonHttpResponse},
};
use parnote_sdk_core::{
    consts::LAMPORTS_PER_SOL,
    crypto::ed25519::{SwapRole, SwapScalars},
    escrow::{AssetChainTag, Status, SwapTerms},
    keys::{WalletRoot, address, derive_bip39_mnemonic_from_external},
    note::receipt::OriginReceipt,
    solana::pubkey::{Pubkey, well_known},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_parnote-cli")
}

fn recover_bin() -> &'static str {
    env!("CARGO_BIN_EXE_parnote-recover")
}

#[test]
fn cli_01_process_hardening_rlimit_core_and_linux_dumpable() {
    let out = Command::new(cli_bin())
        .args(["--json", "hardening-status"])
        .output()
        .expect("spawn parnote-cli");
    assert_eq!(out.status.code(), Some(0));
    let v: Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(v["ok"], json!(true));
    assert_eq!(v["data"]["rlimit_core_cur"], json!(0));
    assert_eq!(v["data"]["rlimit_core_max"], json!(0));
    assert_eq!(v["data"]["dumpable"], json!(0));
}

#[test]
fn cli_01_reject_secret_cli_flags_and_env_vars_in_both_binaries() {
    for bad_flag in [
        "--seed",
        "--mnemonic",
        "--spend-key",
        "--private-key",
        "--secret",
        "--root-bytes",
        "--passphrase",
    ] {
        let out = Command::new(cli_bin())
            .args(["--json", bad_flag, "topsecret", "hardening-status"])
            .output()
            .expect("spawn parnote-cli");
        assert_eq!(
            out.status.code(),
            Some(CliExitCode::Usage.as_u8() as i32),
            "flag {bad_flag} must exit 2"
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(v["error"]["code"], json!("FORBIDDEN_SECRET_CLI_FLAG"));

        let out_rec = Command::new(recover_bin())
            .args([
                "--json",
                &format!("{bad_flag}=topsecret"),
                "--rpc",
                "https://rpc1.example.com",
                "--rpc",
                "https://rpc2.example.org",
                "--target-daemon",
                "http://127.0.0.1:17767",
                "--target-destination",
                "DEST",
            ])
            .output()
            .expect("spawn parnote-recover");
        assert_eq!(
            out_rec.status.code(),
            Some(CliExitCode::Usage.as_u8() as i32),
            "parnote-recover must also reject {bad_flag}"
        );
    }

    for env_key in [
        "PARNOTE_SEED",
        "PARNOTE_MNEMONIC",
        "PARNOTE_SPEND_KEY",
        "PARNOTE_PRIVATE_KEY",
        "PARNOTE_SECRET",
        "PARNOTE_ROOT_BYTES",
        "PARNOTE_PASSPHRASE",
    ] {
        let out = Command::new(cli_bin())
            .env(env_key, "never-allow-env-secret")
            .args(["--json", "hardening-status"])
            .output()
            .expect("spawn parnote-cli");
        assert_eq!(
            out.status.code(),
            Some(CliExitCode::Usage.as_u8() as i32),
            "env var {env_key} must exit 2"
        );
        let v: Value = serde_json::from_slice(&out.stdout).expect("json");
        assert_eq!(v["error"]["code"], json!("FORBIDDEN_SECRET_ENV_VAR"));
    }
}

#[test]
fn cli_01_secret_file_perms_symlink_exclusive_create_and_stdin() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_hex = hex::encode([0x42u8; 64]);

    // 1. Exclusive secret file creation via `wallet init --out-secret-file`
    let created_path = tmp.path().join("wallet.secret");
    let init_out = Command::new(cli_bin())
        .args([
            "--json",
            "wallet",
            "init",
            "--out-secret-file",
            created_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(0));
    let init_v: Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert_eq!(init_v["data"]["secret_revealed"], json!(false));
    assert!(init_v["data"].get("mnemonic").is_none());
    let meta = fs::metadata(&created_path).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);

    // Re-running on existing file MUST fail closed (O_CREAT|O_EXCL)
    let dup_out = Command::new(cli_bin())
        .args([
            "--json",
            "wallet",
            "init",
            "--out-secret-file",
            created_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        dup_out.status.code(),
        Some(CliExitCode::SafetyVeto.as_u8() as i32)
    );

    // 2. Bad permissions (0644) MUST be rejected with exit code 3
    let bad_perm_path = tmp.path().join("bad-perms.secret");
    write_secret_file_exclusive(&bad_perm_path, secret_hex.as_bytes()).unwrap();
    fs::set_permissions(&bad_perm_path, fs::Permissions::from_mode(0o644)).unwrap();
    let err = read_secret_file_strict(&bad_perm_path).unwrap_err();
    assert_eq!(err.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(err.code, "SECRET_FILE_BAD_PERMS");

    // 3. Symlink to a valid 0600 file MUST be rejected with exit code 3
    let good_path = tmp.path().join("good.secret");
    write_secret_file_exclusive(&good_path, secret_hex.as_bytes()).unwrap();
    let link_path = tmp.path().join("link.secret");
    std::os::unix::fs::symlink(&good_path, &link_path).unwrap();
    let sym_err = read_secret_file_strict(&link_path).unwrap_err();
    assert_eq!(sym_err.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(sym_err.code, "SECRET_FILE_SYMLINK_REJECTED");

    // 4. Valid 0600 regular file succeeds via `wallet address --secret-file`
    let ok_file = Command::new(cli_bin())
        .args([
            "--json",
            "--secret-file",
            good_path.to_str().unwrap(),
            "wallet",
            "address",
        ])
        .output()
        .unwrap();
    assert_eq!(ok_file.status.code(), Some(0));
    let addr_v: Value = serde_json::from_slice(&ok_file.stdout).unwrap();
    let expected_addr =
        address(&WalletRoot::from_bytes([0x42u8; 64]).solana_main_account()).to_base58();
    assert_eq!(addr_v["data"]["solana_main_account"], json!(expected_addr));

    // 5. `--secret-stdin` works cleanly without leaking secret in argv or stdout
    let mut child = Command::new(cli_bin())
        .args(["--json", "--secret-stdin", "wallet", "address"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(secret_hex.as_bytes())
        .unwrap();
    let stdin_out = child.wait_with_output().unwrap();
    assert_eq!(stdin_out.status.code(), Some(0));
    let stdin_v: Value = serde_json::from_slice(&stdin_out.stdout).unwrap();
    assert_eq!(stdin_v["data"]["solana_main_account"], json!(expected_addr));
}

#[test]
fn cli_01_wallet_dir_flock_collision_and_reveal_secret_tty_veto() {
    let tmp = tempfile::tempdir().unwrap();
    let _lock = WalletDirLock::acquire(tmp.path()).unwrap();

    // Concurrent process on same --wallet-dir MUST fail closed with exit 3
    let out = Command::new(cli_bin())
        .args([
            "--json",
            "--wallet-dir",
            tmp.path().to_str().unwrap(),
            "hardening-status",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(CliExitCode::SafetyVeto.as_u8() as i32)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["error"]["code"], json!("WALLET_DIR_LOCKED"));

    // `--reveal-secret` on TTY refused (exit 3); allowed on non-TTY
    assert_eq!(
        check_secret_reveal(true, true).unwrap_err().exit_code,
        CliExitCode::SafetyVeto
    );
    assert!(check_secret_reveal(true, false).unwrap());
    assert!(!check_secret_reveal(false, true).unwrap());
}

#[test]
fn cli_yes_safety_guards_and_exit_codes() {
    let esc = Pubkey([0x22; 32]).to_base58();

    // Non-TTY without --yes -> exit 5 (CONFIRMATION_REQUIRED)
    let err_5 = plan_pool_action(
        "withdraw",
        LAMPORTS_PER_SOL,
        &esc,
        50,
        Some("dest"),
        &FundMoveGuards::default(),
        false,
    )
    .unwrap_err();
    assert_eq!(err_5.exit_code, CliExitCode::ConfirmationRequired);

    // --yes missing guards -> exit 2 (Usage)
    let err_2 = plan_pool_action(
        "withdraw",
        LAMPORTS_PER_SOL,
        &esc,
        50,
        Some("dest"),
        &FundMoveGuards {
            yes: true,
            max_amount: Some(LAMPORTS_PER_SOL),
            expected_escrow_program: None,
            expected_deployer_fee_bps: Some(50),
        },
        false,
    )
    .unwrap_err();
    assert_eq!(err_2.exit_code, CliExitCode::Usage);

    // --yes with amount > max_amount -> exit 3 (SafetyVeto)
    let err_amt = plan_pool_action(
        "withdraw",
        2 * LAMPORTS_PER_SOL,
        &esc,
        50,
        Some("dest"),
        &FundMoveGuards {
            yes: true,
            max_amount: Some(LAMPORTS_PER_SOL),
            expected_escrow_program: Some(esc.clone()),
            expected_deployer_fee_bps: Some(50),
        },
        false,
    )
    .unwrap_err();
    assert_eq!(err_amt.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(err_amt.code, "MAX_AMOUNT_EXCEEDED");

    // --yes with mismatched fee bps -> exit 3 (SafetyVeto)
    let err_bps = plan_pool_action(
        "deposit",
        LAMPORTS_PER_SOL,
        &esc,
        50,
        None,
        &FundMoveGuards {
            yes: true,
            max_amount: Some(LAMPORTS_PER_SOL),
            expected_escrow_program: Some(esc.clone()),
            expected_deployer_fee_bps: Some(0),
        },
        false,
    )
    .unwrap_err();
    assert_eq!(err_bps.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(err_bps.code, "DEPLOYER_FEE_BPS_MISMATCH");

    // --yes with matching guards -> Ok
    let ok = plan_pool_action(
        "transfer",
        LAMPORTS_PER_SOL,
        &esc,
        50,
        Some("shielded-dest"),
        &FundMoveGuards {
            yes: true,
            max_amount: Some(LAMPORTS_PER_SOL),
            expected_escrow_program: Some(esc.clone()),
            expected_deployer_fee_bps: Some(50),
        },
        false,
    )
    .unwrap();
    assert_eq!(ok["action"], json!("transfer"));
}

#[test]
fn adr004_derive_from_external_and_derive_target_seed_vectors_and_guards() {
    // Canonical Ed25519 scalar (< L)
    let mut ext = [0u8; 32];
    ext[0] = 0x2a;
    ext[1] = 0x11;
    let ext_hex = hex::encode(ext);

    // 1. Wire asset tag "zephyr:ZPH" MUST be strictly rejected!
    let bad_tag = run_derive_from_external("zephyr:ZPH", &ext_hex, false, false).unwrap_err();
    assert_eq!(bad_tag.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(bad_tag.code, "INVALID_ADR004_CHAIN_TAG");

    // 2. Non-canonical scalar (>= L) for CryptoNote ZPH/XMR MUST be rejected!
    let non_canon = hex::encode([0xFFu8; 32]);
    let bad_scalar = run_derive_from_external("ZPH", &non_canon, false, false).unwrap_err();
    assert_eq!(bad_scalar.exit_code, CliExitCode::SafetyVeto);

    // 3. Valid ZPH, XMR, BTC match SDK golden derivation & omit mnemonic unless --reveal-secret
    for chain in ["ZPH", "XMR", "BTC"] {
        let redacted = run_derive_from_external(chain, &ext_hex, false, false).unwrap();
        assert_eq!(redacted["secret_revealed"], json!(false));
        assert!(redacted.get("mnemonic").is_none());

        let revealed = run_derive_from_external(chain, &ext_hex, true, false).unwrap();
        assert_eq!(revealed["secret_revealed"], json!(true));
        let expected_mnem = derive_bip39_mnemonic_from_external(chain, &ext).unwrap();
        assert_eq!(revealed["mnemonic"], json!(expected_mnem.as_str()));
        let root = WalletRoot::from_mnemonic(&expected_mnem, "").unwrap();
        assert_eq!(
            revealed["solana_main_account"],
            json!(address(&root.solana_main_account()).to_base58())
        );
    }

    // 4. derive-target-seed matches SDK & emits spend-authority warning
    let root = WalletRoot::from_bytes([0x55u8; 64]);
    let root_hex = hex::encode(root.as_bytes());
    let seed_out = run_derive_target_seed("BTC", &root_hex, false, true, false).unwrap();
    assert_eq!(seed_out["warning"], json!(SPEND_AUTHORITY_WARNING));
    assert_eq!(
        seed_out["derived_hex"],
        json!(hex::encode(*root.derive_target_wallet_seed("BTC").unwrap()))
    );

    let cn_out = run_derive_target_seed("ZPH", &root_hex, true, true, false).unwrap();
    assert_eq!(
        cn_out["derived_hex"],
        json!(hex::encode(
            *root.derive_cryptonote_spend_key("ZPH").unwrap()
        ))
    );

    // Binary invocation emits SPEND_AUTHORITY_WARNING on stderr & omits secret without --reveal-secret
    let mut child = Command::new(cli_bin())
        .args([
            "--json",
            "--secret-stdin",
            "derive-target-seed",
            "--chain",
            "ZPH",
            "--cryptonote-spend-key",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(root_hex.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("FULL SPEND AUTHORITY"));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["data"].get("derived_hex").is_none());
}

#[test]
fn swap_preview_adr005_memo_default_on_opt_out_close_settled_and_receipt() {
    let esc = Pubkey([0x22; 32]).to_base58();
    let pda = Pubkey([0x77; 32]).to_base58();
    let guards = FundMoveGuards {
        yes: true,
        max_amount: Some(5 * LAMPORTS_PER_SOL),
        expected_escrow_program: Some(esc.clone()),
        expected_deployer_fee_bps: Some(50),
    };

    // Default-ON bilateral memo when both user & maker opt in (canonical 50 bps ticks)
    let prev_on = build_swap_preview(
        "sol_to_zph",
        true,
        &esc,
        50,
        LAMPORTS_PER_SOL,
        50_000_000_000_000,
        &pda,
        4_991_055_603,
        5_041_090_935,
        false,
        true,
        &guards,
        false,
    )
    .unwrap();
    assert_eq!(prev_on.deployer_fee_bps, 50);
    assert_eq!(prev_on.deployer_fee_lamports, 5_000_000);
    assert!(prev_on.negotiated_oracle_memo_enabled);
    assert_eq!(
        prev_on.oracle_memo_text.as_deref(),
        Some(format!("PNQ1:ZPH:{pda}:4991055603:5041090935").as_str())
    );

    // `--no-oracle-memo` disables memo even if maker opted in
    let prev_off = build_swap_preview(
        "zph_to_sol",
        false,
        &esc,
        50,
        LAMPORTS_PER_SOL,
        50_000_000_000_000,
        &pda,
        4_991_055_603,
        5_041_090_935,
        true,
        true,
        &guards,
        false,
    )
    .unwrap();
    assert!(!prev_off.negotiated_oracle_memo_enabled);
    assert!(prev_off.oracle_memo_text.is_none());

    // `close_settled_state` (0x08) builds valid rent-reclaim tx with NO memo
    let close = build_close_settled_state_tx(
        &esc,
        50,
        &Pubkey([0x33; 32]).to_base58(),
        &pda,
        &Pubkey([0xA1; 32]).to_base58(),
        &Pubkey([0xB2; 32]).to_base58(),
        &Pubkey([0xA1; 32]).to_base58(),
        true,
        [0x11; 32],
        &guards,
        false,
    )
    .unwrap();
    assert_eq!(close["opcode_hex"], json!("0x08"));
    assert_eq!(close["oracle_memo_attached"], json!(false));

    // Origin Receipt v1 static inspection round-trip
    let rcpt = OriginReceipt {
        pool_program: Pubkey([0x11; 32]),
        target: [0x99; 64],
        target_event: 0,
        challenge: [0u8; 32],
        notes: Vec::new(),
        dummies: Vec::new(),
        attestation: None,
    };
    let rcpt_hex = hex::encode(rcpt.encode());
    let inspected = inspect_origin_receipt_hex(&rcpt_hex).unwrap();
    assert_eq!(inspected["format"], json!("PNRCPT01"));
    assert_eq!(
        inspected["pool_program"],
        json!(Pubkey([0x11; 32]).to_base58())
    );
}

#[test]
fn relay_examples_separate_open_bounty_bind0_and_sponsored_bundle_bind1() {
    let pool = Pubkey([0x11; 32]).to_base58();
    let esc = Pubkey([0x22; 32]).to_base58();
    let fee_rec = Pubkey([0x33; 32]).to_base58();
    let relayer = Pubkey([0x44; 32]).to_base58();

    let open_bounty = build_relay_example(
        RelayExampleMode::OpenBountyBind0,
        &pool,
        &esc,
        50,
        &fee_rec,
        &relayer,
        LAMPORTS_PER_SOL,
        10_000_000,
    )
    .unwrap();
    assert_eq!(open_bounty["mode"], json!("open_bounty_relay"));
    assert_eq!(open_bounty["bind_fee_recipient"], json!(0));
    assert_eq!(open_bounty["proof_flags_hex"], json!("0x02"));
    assert_eq!(open_bounty["wire_caller_flags_hex"], json!("0x00"));
    assert_eq!(open_bounty["bundle_tx_count"], json!(1));
    assert_eq!(open_bounty["fund_ix_opcode_hex"], json!("0x0a"));

    let sponsored = build_relay_example(
        RelayExampleMode::SponsoredBundleBind1,
        &pool,
        &esc,
        50,
        &fee_rec,
        &relayer,
        LAMPORTS_PER_SOL,
        10_000_000,
    )
    .unwrap();
    assert_eq!(sponsored["mode"], json!("sponsored_atomic_bundle"));
    assert_eq!(sponsored["bind_fee_recipient"], json!(1));
    assert_eq!(sponsored["proof_flags_hex"], json!("0x03"));
    assert_eq!(sponsored["wire_caller_flags_hex"], json!("0x01"));
    assert_eq!(sponsored["bundle_tx_count"], json!(3));
    assert_eq!(sponsored["fund_ix_opcode_hex"], json!("0x0a"));
}

// ---------------------------------------------------------------------------
// Standalone Seed-Only Recovery (`parnote-recover`) tests
// ---------------------------------------------------------------------------

struct FixedClock(std::sync::atomic::AtomicU64);
impl FixedClock {
    fn new() -> Self {
        Self(std::sync::atomic::AtomicU64::new(10_000))
    }
}
impl HostClockCallback for FixedClock {
    fn monotonic_ms(&self) -> CommonResult<u64> {
        Ok(self.0.fetch_add(250, std::sync::atomic::Ordering::SeqCst))
    }
    fn device_utc(&self) -> CommonResult<i64> {
        Ok(1_900_000_000)
    }
}

struct MockRecoveryRpc {
    accounts: Mutex<BTreeMap<Pubkey, (Pubkey, Vec<u8>)>>,
}

impl MockRecoveryRpc {
    fn new(accounts: BTreeMap<Pubkey, (Pubkey, Vec<u8>)>) -> Self {
        Self {
            accounts: Mutex::new(accounts),
        }
    }
}

impl HostHttpTransportCallback for MockRecoveryRpc {
    fn get(
        &self,
        _url: String,
        _headers: Vec<CommonHttpHeader>,
    ) -> CommonResult<CommonHttpResponse> {
        Ok(CommonHttpResponse {
            status: 404,
            body: Vec::new(),
            retry_after_s: None,
        })
    }

    fn post(
        &self,
        _url: String,
        _headers: Vec<CommonHttpHeader>,
        body: Vec<u8>,
    ) -> CommonResult<CommonHttpResponse> {
        let req: Value = serde_json::from_slice(&body).map_err(|e| CommonError::Other {
            message: e.to_string(),
        })?;
        let id = req.get("id").cloned().unwrap_or(json!(1));
        let rpc_method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req
            .get("params")
            .and_then(|p| p.as_array())
            .cloned()
            .unwrap_or_default();
        let map = self.accounts.lock().unwrap();

        let result = match rpc_method {
            "getMultipleAccounts" => {
                let keys = params[0].as_array().cloned().unwrap_or_default();
                let mut vals = Vec::new();
                for k in keys {
                    let pk = Pubkey::from_base58(k.as_str().unwrap()).unwrap();
                    if let Some((owner, data)) = map.get(&pk) {
                        vals.push(json!({
                            "data": [b64_encode(data), "base64"],
                            "executable": false,
                            "lamports": 10_000_000u64,
                            "owner": owner.to_base58(),
                            "rentEpoch": 0,
                        }));
                    } else {
                        vals.push(Value::Null);
                    }
                }
                json!({ "context": { "slot": 100u64 }, "value": vals })
            }
            "getProgramAccounts" => {
                let prog = Pubkey::from_base58(params[0].as_str().unwrap()).unwrap();
                let filters = params
                    .get(1)
                    .and_then(|o| o.get("filters"))
                    .and_then(|f| f.as_array())
                    .cloned()
                    .unwrap_or_default();
                let mut size_f: Option<usize> = None;
                let mut memcmp_f: Option<(usize, Vec<u8>)> = None;
                for f in filters {
                    if let Some(sz) = f.get("dataSize").and_then(|x| x.as_u64()) {
                        size_f = Some(sz as usize);
                    }
                    if let Some(mc) = f.get("memcmp") {
                        let off = mc["offset"].as_u64().unwrap() as usize;
                        let bytes = bs58::decode(mc["bytes"].as_str().unwrap())
                            .into_vec()
                            .unwrap();
                        memcmp_f = Some((off, bytes));
                    }
                }
                let mut matches = Vec::new();
                for (pk, (owner, data)) in map.iter() {
                    if *owner != prog {
                        continue;
                    }
                    if let Some(sz) = size_f
                        && data.len() != sz
                    {
                        continue;
                    }
                    if let Some((off, ref needle)) = memcmp_f
                        && (data.len() < off + needle.len()
                            || &data[off..off + needle.len()] != needle.as_slice())
                    {
                        continue;
                    }
                    matches.push(json!({
                        "pubkey": pk.to_base58(),
                        "account": {
                            "data": [b64_encode(data), "base64"],
                            "executable": false,
                            "lamports": 10_000_000u64,
                            "owner": owner.to_base58(),
                            "rentEpoch": 0,
                        }
                    }));
                }
                json!(matches)
            }
            "getSignaturesForAddress" => json!([]),
            _ => json!(null),
        };

        Ok(CommonHttpResponse {
            status: 200,
            body: serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                .unwrap(),
            retry_after_s: None,
        })
    }
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn make_program_accounts(prog_id: Pubkey, elf: &[u8]) -> [(Pubkey, (Pubkey, Vec<u8>)); 2] {
    let ldr = well_known::bpf_loader_upgradeable();
    let (pdata_key, _) = Pubkey::find_program_address(&[prog_id.as_bytes()], &ldr);
    let mut prog_data = Vec::with_capacity(36);
    prog_data.extend_from_slice(&2u32.to_le_bytes());
    prog_data.extend_from_slice(pdata_key.as_bytes());
    let mut pdata_bytes = Vec::with_capacity(45 + elf.len());
    pdata_bytes.extend_from_slice(&3u32.to_le_bytes());
    pdata_bytes.extend_from_slice(&1u64.to_le_bytes());
    pdata_bytes.push(0); // immutable
    pdata_bytes.extend_from_slice(&[0u8; 32]);
    pdata_bytes.extend_from_slice(elf);
    [(prog_id, (ldr, prog_data)), (pdata_key, (ldr, pdata_bytes))]
}

#[test]
fn standalone_seed_only_recovery_zero_deps_read_only_default_and_execute_guards() {
    // Must reject < 2 RPCs or duplicate-host RPCs
    assert_eq!(
        build_recovery_endpoints(&["https://rpc1.example.com".into()], false)
            .unwrap_err()
            .exit_code,
        CliExitCode::Usage
    );
    assert_eq!(
        build_recovery_endpoints(
            &[
                "https://rpc1.example.com/a".into(),
                "https://rpc1.example.com/b".into()
            ],
            false
        )
        .unwrap_err()
        .exit_code,
        CliExitCode::SafetyVeto
    );

    let pool_id = Pubkey([0x11; 32]);
    let esc_id = Pubkey([0x22; 32]);
    let pool_elf = b"parnote-pool-recover-test";
    let esc_elf = b"parnote-escrow-recover-test";
    let fee_rec = Pubkey([0x33; 32]);

    let alice_root = WalletRoot::from_bytes([0x61; 64]);
    let bob_root = WalletRoot::from_bytes([0x71; 64]);
    let alice_salt = [0xAA; 16];
    let bob_salt = [0xBB; 16];
    let sc_a = SwapScalars::derive(
        SwapRole::Alice,
        &alice_root.swap_seed().0,
        &esc_id.0,
        &alice_salt,
    )
    .unwrap();
    let sc_b =
        SwapScalars::derive(SwapRole::Bob, &bob_root.swap_seed().0, &esc_id.0, &bob_salt).unwrap();

    // Place a settled Claimed swap at Alice key index 2 (after 2 unused indices 0, 1)
    let terms = SwapTerms {
        asset_chain_tag: AssetChainTag::new("zephyr:ZPH").unwrap(),
        alice_refund_auth: address(&alice_root.alice_refund_auth(2)),
        bob_claim_auth: address(&bob_root.bob_claim_auth(0)),
        S_a: sc_a.spend_pub(),
        S_b: sc_b.spend_pub(),
        U_a: sc_a.view_pub(),
        U_b: sc_b.view_pub(),
        alice_salt,
        bob_salt,
        zeph_height_hint: 500_000,
        payout_amount: LAMPORTS_PER_SOL,
        claim_stipend: 20_000_000,
        target_amount: 50_000_000_000_000,
        t0: 1_900_001_000,
        t_ready_deadline: 1_900_006_000,
        t2: 1_900_030_000,
        claim_window: 3_600,
        target_min_conf: 20,
    };
    let addrs = terms.addresses(&esc_id);
    // Encode 216-byte Settled Claimed layout (`kind = 2, version = 3`)
    let mut settled = vec![0u8; 216];
    settled[0] = 2;
    settled[1] = 3;
    settled[2] = Status::Claimed as u8;
    settled[3] = 0x03; // stipend_disbursed | vault_settled
    settled[4] = addrs.state_bump;
    settled[5] = addrs.vault_bump;
    settled[8..16].copy_from_slice(&1_900_005_000i64.to_le_bytes());
    settled[16..24].copy_from_slice(&500_000u64.to_le_bytes());
    settled[24..56].copy_from_slice(terms.alice_refund_auth.as_bytes());
    settled[56..88].copy_from_slice(terms.bob_claim_auth.as_bytes());
    settled[88..104].copy_from_slice(&alice_salt);
    settled[104..136].copy_from_slice(&terms.U_b);
    settled[136..168].copy_from_slice(&sc_b.s.to_bytes());
    settled[168..184].copy_from_slice(&terms.asset_chain_tag.0);
    settled[184..216].copy_from_slice(&terms.S_b);

    let mut accounts = BTreeMap::new();
    for (k, v) in make_program_accounts(pool_id, pool_elf) {
        accounts.insert(k, v);
    }
    for (k, v) in make_program_accounts(esc_id, esc_elf) {
        accounts.insert(k, v);
    }
    accounts.insert(addrs.state, (esc_id, settled));

    let rpc = Arc::new(MockRecoveryRpc::new(accounts));
    let clock = Arc::new(FixedClock::new());
    let pins = CommonDevnetPinsConfig {
        pool_program_id: pool_id.to_base58(),
        pool_elf_len: pool_elf.len() as u32,
        pool_elf_sha256_hex: hex::encode(Sha256::digest(pool_elf)),
        escrow_program_id: esc_id.to_base58(),
        escrow_elf_len: esc_elf.len() as u32,
        escrow_elf_sha256_hex: hex::encode(Sha256::digest(esc_elf)),
        deployer_fee_bps: 50,
        deployer_fee_recipient: fee_rec.to_base58(),
    };

    // 1. Default read-only scan with gap_limit=5 finds index 2 cleanly and NEVER executes!
    let base_cfg = RecoveryConfig {
        rpc_urls: vec![
            "https://op1.example.com".into(),
            "https://op2.example.org".into(),
        ],
        target_daemon_url: "http://127.0.0.1:17767".into(),
        target_destination: "ZPH_DEST_ADDR".into(),
        settle_destination: None,
        gap_limit: 5,
        execute_settle: false,
        execute_sweep: false,
        allow_private_urls: true,
        devnet_pins: Some(pins.clone()),
        guards: FundMoveGuards::default(),
    };
    let alice_hex = hex::encode(alice_root.as_bytes());
    let ro = run_seed_only_recovery(
        &base_cfg,
        &alice_hex,
        Some(rpc.clone()),
        Some(clock.clone()),
        false,
    )
    .unwrap();
    assert_eq!(ro.mode, "read_only");
    assert!(!ro.maker_dependency);
    assert!(!ro.registry_dependency);
    assert!(!ro.mirror_dependency);
    assert_eq!(ro.gap_limit, 5);
    assert_eq!(ro.found_count, 1);
    assert_eq!(ro.items[0].key_index, 2);
    assert_eq!(ro.items[0].planned_action, "sweep");
    assert!(
        !ro.items[0].executed,
        "read-only mode must NOT execute sweep"
    );

    // 2. Narrow gap_limit=2 stops after indices 0, 1 (demonstrating configurable --gap-limit)
    let mut narrow_cfg = base_cfg.clone();
    narrow_cfg.gap_limit = 2;
    let narrow = run_seed_only_recovery(
        &narrow_cfg,
        &alice_hex,
        Some(rpc.clone()),
        Some(clock.clone()),
        false,
    )
    .unwrap();
    assert_eq!(narrow.found_count, 0);

    // 3. Explicit --execute-sweep without --yes on non-TTY -> exit 5 (CONFIRMATION_REQUIRED)
    let mut exec_no_yes = base_cfg.clone();
    exec_no_yes.execute_sweep = true;
    assert_eq!(
        run_seed_only_recovery(
            &exec_no_yes,
            &alice_hex,
            Some(rpc.clone()),
            Some(clock.clone()),
            false,
        )
        .unwrap_err()
        .exit_code,
        CliExitCode::ConfirmationRequired
    );

    // 4. Explicit --execute-sweep WITH matching --yes guards -> executes cleanly!
    let mut exec_yes = base_cfg;
    exec_yes.execute_sweep = true;
    exec_yes.guards = FundMoveGuards {
        yes: true,
        max_amount: Some(LAMPORTS_PER_SOL),
        expected_escrow_program: Some(esc_id.to_base58()),
        expected_deployer_fee_bps: Some(50),
    };
    let ex = run_seed_only_recovery(&exec_yes, &alice_hex, Some(rpc), Some(clock), false).unwrap();
    assert_eq!(ex.mode, "execute");
    assert_eq!(ex.found_count, 1);
    assert!(ex.items[0].executed);
}
