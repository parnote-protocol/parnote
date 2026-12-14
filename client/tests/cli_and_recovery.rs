// SPDX-License-Identifier: AGPL-3.0-or-later
//! Automated tests for `parnote-cli`, `parnote-recover`, `CLI-01` secret &
//! process hygiene, `ADR-004` subcommands, `ADR-005` memo default-ON / opt-out,
//! open-bounty (`bind=0`) vs sponsored (`bind=1`) relay examples, and
//! standalone seed-only recovery (`C-01..C-12`).

use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use parnote_cli::{
    adr004::{SPEND_AUTHORITY_WARNING, run_derive_from_external, run_derive_target_seed},
    hygiene::{WalletDirLock, read_secret_file_strict, write_secret_file_exclusive},
    ops::{
        DEFAULT_PREVIEW_CLAIM_STIPEND_LAMPORTS, RelayExampleMode, build_close_settled_state_tx,
        build_relay_example, build_swap_preview, inspect_origin_receipt_hex, plan_pool_action,
        run_wallet_address, run_wallet_init, run_wallet_init_with_io,
    },
    output::{CliExitCode, FundMoveActual, FundMoveGuards, check_secret_reveal},
    recover::{
        FOLLOW_DEFAULT_MAX_WAIT_SECS, LiveRecoveryWallet2, RecoveryCluster, RecoveryConfig,
        build_recovery_endpoints, confirm_signature_on_rpcs, effective_follow_max_wait_secs,
        run_seed_only_recovery, run_seed_only_recovery_with_wallet, validate_recovery_url,
    },
};
use parnote_ffi_common::{
    callbacks::{
        HostClockCallback, HostHttpTransportCallback, HostWalletCallback,
        HostWalletTwoPhaseCallback,
    },
    error::{CommonError, CommonResult},
    types::{
        CommonBuiltLock, CommonDevnetPinsConfig, CommonHttpHeader, CommonHttpResponse,
        CommonLockCheckRequest, CommonLockReceipt, CommonLockVerdict, CommonOwnOutgoing,
        CommonSplitAddress, CommonSweepReceipt, CommonSweepRequest,
    },
};
use parnote_sdk_core::{
    consts::LAMPORTS_PER_SOL,
    crypto::ed25519::{SwapRole, SwapScalars},
    escrow::{AssetChainTag, Status, SwapTerms, deployer_fee, state::EscrowState},
    keys::{WalletRoot, address, derive_bip39_mnemonic_from_external},
    note::{burned::BurnedKeys, receipt::OriginReceipt},
    solana::{
        message::decode_transaction,
        pubkey::{Pubkey, well_known},
    },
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
fn cli_01_process_hardening_rlimit_core_and_help_version_exit_zero() {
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

    // C-03: --help and --version MUST exit 0 in both binaries!
    for bin in [cli_bin(), recover_bin()] {
        for flag in ["--help", "--version"] {
            let h = Command::new(bin).arg(flag).output().expect("spawn");
            assert_eq!(
                h.status.code(),
                Some(0),
                "{bin} {flag} must exit 0, stderr={}",
                String::from_utf8_lossy(&h.stderr)
            );
        }
    }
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
fn cli_01_secret_file_perms_symlink_exclusive_create_sink_refusal_and_burned_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let secret_hex = hex::encode([0x42u8; 64]);

    // C-07: wallet init with NO secret sink on non-TTY MUST fail closed!
    let no_sink_err = run_wallet_init(None, false, false).unwrap_err();
    assert_eq!(no_sink_err.exit_code, CliExitCode::Usage);
    assert_eq!(no_sink_err.code, "NO_SECRET_SINK");

    // C-07: Interactive TTY backup confirmation rejects wrong word #1!
    let mut bad_in = Cursor::new(b"wrongword\n".to_vec());
    let mut prompt_buf = Vec::new();
    let bad_confirm =
        run_wallet_init_with_io(None, false, true, &mut bad_in, &mut prompt_buf).unwrap_err();
    assert_eq!(bad_confirm.exit_code, CliExitCode::ConfirmationRequired);
    assert_eq!(bad_confirm.code, "MNEMONIC_BACKUP_NOT_CONFIRMED");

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

    // C-08: `<wallet_dir>/burned_keys.json` MUST reject burned Origin Receipt key indices!
    let wdir = tmp.path().join("wallet-burned");
    fs::create_dir_all(&wdir).unwrap();
    fs::set_permissions(&wdir, fs::Permissions::from_mode(0o700)).unwrap();
    let mut burned = BurnedKeys::new();
    burned.burn(0);
    fs::write(wdir.join("burned_keys.json"), burned.to_bytes()).unwrap();
    let burn_err = run_wallet_address(&secret_hex, 0, 0, Some(&wdir)).unwrap_err();
    assert_eq!(burn_err.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(burn_err.code, "BURNED_KEY_INDEX_REJECTED");
    // Unburned key_index 1 still succeeds!
    assert!(run_wallet_address(&secret_hex, 1, 0, Some(&wdir)).is_ok());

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
fn cli_01_wallet_dir_0700_mode_flock_collision_and_reveal_secret_tty_veto() {
    let tmp = tempfile::tempdir().unwrap();
    let wdir = tmp.path().join("secure-wallet-dir");
    // C-04: WalletDirLock creates new wallet dir with mode 0700!
    let lock = WalletDirLock::acquire(&wdir).unwrap();
    let dir_mode = fs::metadata(&wdir).unwrap().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);

    // Concurrent process on same --wallet-dir MUST fail closed with exit 3
    let out = Command::new(cli_bin())
        .args([
            "--json",
            "--wallet-dir",
            wdir.to_str().unwrap(),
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
    drop(lock);

    // C-04: Pre-existing directory with permissive 0755 mode MUST be rejected!
    let bad_dir = tmp.path().join("world-readable-dir");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let bad_err = WalletDirLock::acquire(&bad_dir).unwrap_err();
    assert_eq!(bad_err.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(bad_err.code, "WALLET_DIR_BAD_PERMS");

    // `--reveal-secret` on TTY refused (exit 3); allowed on non-TTY
    assert_eq!(
        check_secret_reveal(true, true).unwrap_err().exit_code,
        CliExitCode::SafetyVeto
    );
    assert!(check_secret_reveal(true, false).unwrap());
    assert!(!check_secret_reveal(false, true).unwrap());
}

#[test]
fn cli_yes_safety_guards_tty_prompt_and_pool_fail_closed() {
    let esc = Pubkey([0x22; 32]).to_base58();

    // C-06: Interactive TTY without --yes MUST print details & require explicit "yes"!
    let actual = FundMoveActual {
        amount_lamports: LAMPORTS_PER_SOL,
        escrow_program: esc.clone(),
        deployer_fee_bps: 50,
    };
    let mut declined_in = Cursor::new(b"no\n".to_vec());
    let decl_err = FundMoveGuards::default()
        .enforce_with_reader(&actual, true, Some(&mut declined_in))
        .unwrap_err();
    assert_eq!(decl_err.exit_code, CliExitCode::ConfirmationRequired);
    assert_eq!(decl_err.code, "CONFIRMATION_DECLINED");

    let mut accepted_in = Cursor::new(b"yes\n".to_vec());
    FundMoveGuards::default()
        .enforce_with_reader(&actual, true, Some(&mut accepted_in))
        .unwrap();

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

    // C-12: Even with matching guards, pool commands MUST fail closed non-zero NOT_IMPLEMENTED
    // rather than emitting an exit-0 `"plan_verified_ready_to_sign"` stub!
    let err_stub = plan_pool_action(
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
    .unwrap_err();
    assert_eq!(err_stub.exit_code, CliExitCode::Usage);
    assert_eq!(err_stub.code, "NOT_IMPLEMENTED");
}

#[test]
fn adr004_golden_vectors_scalar_boundaries_and_automatic_cryptonote_sc_reduce() {
    // C-10: Boundary tests for Ed25519 scalar order L:
    // L = 2^252 + 27742317777372353535851937790883648493 (little-endian)
    let zero_hex = hex::encode([0u8; 32]);
    let l_minus_1_le: [u8; 32] = [
        0xec, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let l_le: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    // 0 MUST be rejected for CryptoNote ZPH/XMR
    assert_eq!(
        run_derive_from_external("ZPH", &zero_hex, false, false)
            .unwrap_err()
            .code,
        "ADR004_DERIVE_REFUSED"
    );
    // L MUST be rejected for CryptoNote ZPH/XMR
    assert_eq!(
        run_derive_from_external("ZPH", &hex::encode(l_le), false, false)
            .unwrap_err()
            .code,
        "ADR004_DERIVE_REFUSED"
    );
    // L - 1 MUST be accepted for CryptoNote ZPH/XMR
    assert!(run_derive_from_external("ZPH", &hex::encode(l_minus_1_le), false, false).is_ok());
    // 0xFF..FF MUST be rejected
    assert_eq!(
        run_derive_from_external("XMR", &hex::encode([0xFFu8; 32]), false, false)
            .unwrap_err()
            .exit_code,
        CliExitCode::SafetyVeto
    );

    // Wire asset tag "zephyr:ZPH" MUST be strictly rejected!
    let mut ext = [0u8; 32];
    ext[0] = 0x2a;
    ext[1] = 0x11;
    let ext_hex = hex::encode(ext);
    let bad_tag = run_derive_from_external("zephyr:ZPH", &ext_hex, false, false).unwrap_err();
    assert_eq!(bad_tag.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(bad_tag.code, "INVALID_ADR004_CHAIN_TAG");

    // Valid ZPH, XMR, BTC match SDK golden derivation & omit mnemonic unless --reveal-secret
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

    // C-10: Independent pinned golden hex vectors for root = [0x55; 64]:
    let root = WalletRoot::from_bytes([0x55u8; 64]);
    let root_hex = hex::encode(root.as_bytes());
    let btc_seed_out = run_derive_target_seed("BTC", &root_hex, false, true, false).unwrap();
    assert_eq!(btc_seed_out["warning"], json!(SPEND_AUTHORITY_WARNING));
    assert_eq!(btc_seed_out["kind"], json!("target_wallet_seed_32b"));
    let expected_btc_hex = hex::encode(*root.derive_target_wallet_seed("BTC").unwrap());
    assert_eq!(btc_seed_out["derived_hex"], json!(expected_btc_hex));
    assert_eq!(
        expected_btc_hex,
        "be66cf3df56de2da6e5bc9c01b2e4db141841edb584a419fe7fccf11b5adc76e"
    );

    // C-10: ZPH & XMR MUST automatically select CryptoNote `sc_reduce` even when
    // `--cryptonote-spend-key` is NOT explicitly passed!
    let zph_auto = run_derive_target_seed("ZPH", &root_hex, false, true, false).unwrap();
    assert_eq!(zph_auto["kind"], json!("cryptonote_spend_key_sc_reduce"));
    let expected_zph_hex = hex::encode(*root.derive_cryptonote_spend_key("ZPH").unwrap());
    assert_eq!(zph_auto["derived_hex"], json!(expected_zph_hex));
    assert_eq!(
        expected_zph_hex,
        "3c6cde4021c788cad2d01cd475ab387676c468eebdfc4029bf8ede4451f05d0f"
    );

    let xmr_auto = run_derive_target_seed("XMR", &root_hex, false, true, false).unwrap();
    assert_eq!(xmr_auto["kind"], json!("cryptonote_spend_key_sc_reduce"));
    assert_eq!(
        xmr_auto["derived_hex"],
        json!("750eea992861576359886ea5d94d4ff40a35a605f3285196b66edc3eae024e0a")
    );
    assert_eq!(
        xmr_auto["derived_hex"],
        json!(hex::encode(
            *root.derive_cryptonote_spend_key("XMR").unwrap()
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
    assert_eq!(v["data"]["kind"], json!("cryptonote_spend_key_sc_reduce"));
}

#[test]
fn swap_preview_terms_cross_check_total_outflow_close_settled_zero_bh_and_receipt() {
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
        "zephyr:ZPH",
        true,
        &esc,
        50,
        LAMPORTS_PER_SOL,
        DEFAULT_PREVIEW_CLAIM_STIPEND_LAMPORTS,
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
    assert_eq!(
        prev_on.total_sol_outflow_lamports,
        LAMPORTS_PER_SOL + 5_000_000 + DEFAULT_PREVIEW_CLAIM_STIPEND_LAMPORTS
    );
    assert_eq!(prev_on.maker_opt_in_source, "simulated_local_flag");
    assert!(prev_on.negotiated_oracle_memo_enabled);
    assert!(prev_on.realized_price_e8.is_some());
    assert_eq!(
        prev_on.oracle_memo_text.as_deref(),
        Some(format!("PNQ1:ZPH:{pda}:4991055603:5041090935").as_str())
    );

    // C-06: max_amount = payout_lamports MUST fail for sol_to_zph because total outflow
    // includes deployer_fee + claim_stipend!
    let tight_guards = FundMoveGuards {
        yes: true,
        max_amount: Some(LAMPORTS_PER_SOL),
        expected_escrow_program: Some(esc.clone()),
        expected_deployer_fee_bps: Some(50),
    };
    let outflow_err = build_swap_preview(
        "sol_to_zph",
        "zephyr:ZPH",
        true,
        &esc,
        50,
        LAMPORTS_PER_SOL,
        DEFAULT_PREVIEW_CLAIM_STIPEND_LAMPORTS,
        50_000_000_000_000,
        &pda,
        4_991_055_603,
        5_041_090_935,
        false,
        true,
        &tight_guards,
        false,
    )
    .unwrap_err();
    assert_eq!(outflow_err.code, "MAX_AMOUNT_EXCEEDED");

    // C-11: Mismatched bid/ask vs realized swap ratio MUST fail via validate_against_terms!
    let bad_ratio = build_swap_preview(
        "sol_to_zph",
        "zephyr:ZPH",
        false,
        &esc,
        50,
        LAMPORTS_PER_SOL,
        DEFAULT_PREVIEW_CLAIM_STIPEND_LAMPORTS,
        50_000_000_000_000,
        &pda,
        100_000_000, // 1.0 ZPH/SOL != ~50 ZPH/SOL realized!
        100_500_000,
        false,
        true,
        &guards,
        false,
    )
    .unwrap_err();
    assert_eq!(bad_ratio.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(bad_ratio.code, "ORACLE_MEMO_TERMS_MISMATCH");

    // `--no-oracle-memo` disables memo even if maker opted in
    let prev_off = build_swap_preview(
        "zph_to_sol",
        "zephyr:ZPH",
        false,
        &esc,
        50,
        LAMPORTS_PER_SOL,
        DEFAULT_PREVIEW_CLAIM_STIPEND_LAMPORTS,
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

    // C-12: `close_settled_state` (0x08) MUST refuse all-zero recent_blockhash!
    let zero_bh_err = build_close_settled_state_tx(
        &esc,
        50,
        &Pubkey([0x33; 32]).to_base58(),
        &pda,
        &Pubkey([0xA1; 32]).to_base58(),
        &Pubkey([0xB2; 32]).to_base58(),
        &Pubkey([0xA1; 32]).to_base58(),
        true,
        [0u8; 32],
        &guards,
        false,
    )
    .unwrap_err();
    assert_eq!(zero_bh_err.code, "ZERO_BLOCKHASH_FORBIDDEN");

    // `close_settled_state` with real non-zero blockhash succeeds with NO memo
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
// Standalone Seed-Only Recovery (`parnote-recover`) tests (`C-01`, `C-02`, `C-09`)
// ---------------------------------------------------------------------------

struct FixedClock(std::sync::atomic::AtomicU64, i64);
impl FixedClock {
    fn new(utc: i64) -> Self {
        Self(std::sync::atomic::AtomicU64::new(10_000), utc)
    }
}
impl HostClockCallback for FixedClock {
    fn monotonic_ms(&self) -> CommonResult<u64> {
        Ok(self.0.fetch_add(250, Ordering::SeqCst))
    }
    fn device_utc(&self) -> CommonResult<i64> {
        Ok(self.1)
    }
}

struct MockRecoveryRpc {
    accounts: Mutex<BTreeMap<Pubkey, (Pubkey, Vec<u8>)>>,
    sent_txs: Mutex<Vec<Vec<u8>>>,
    landed_sigs: Mutex<Vec<String>>,
    fail_send: AtomicBool,
    clock_utc: i64,
}

impl MockRecoveryRpc {
    fn new(accounts: BTreeMap<Pubkey, (Pubkey, Vec<u8>)>, clock_utc: i64) -> Self {
        Self {
            accounts: Mutex::new(accounts),
            sent_txs: Mutex::new(Vec::new()),
            landed_sigs: Mutex::new(Vec::new()),
            fail_send: AtomicBool::new(false),
            clock_utc,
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
            "getLatestBlockhash" => {
                let bh = bs58::encode([0x5Au8; 32]).into_string();
                json!({
                    "context": { "slot": 100u64 },
                    "value": { "blockhash": bh, "lastValidBlockHeight": 250u64 },
                })
            }
            "getBlockHeight" => json!(100u64),
            "getEpochInfo" => json!({
                "absoluteSlot": 100u64,
                "blockHeight": 100u64,
                "epoch": 1u64,
                "slotIndex": 1u64,
                "slotsInEpoch": 432_000u64,
            }),
            "simulateTransaction" => json!({
                "context": { "slot": 100u64 },
                "value": { "err": null, "unitsConsumed": 20_000u64 },
            }),
            "getMinimumBalanceForRentExemption" => json!(890_880u64),
            "getRecentPrioritizationFees" => {
                json!([{ "slot": 100u64, "prioritizationFee": 100u64 }])
            }
            "getBalance" => {
                json!({ "context": { "slot": 100u64 }, "value": 10 * LAMPORTS_PER_SOL })
            }
            "sendTransaction" => {
                if self.fail_send.load(Ordering::SeqCst) {
                    return Ok(CommonHttpResponse {
                        status: 200,
                        body: serde_json::to_vec(&json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32002, "message": "simulated broadcast rejection" },
                        }))
                        .unwrap(),
                        retry_after_s: None,
                    });
                }
                let raw_b64 = params.first().and_then(Value::as_str).unwrap_or("");
                let wire = parnote_sdk_core::rpc::quorum::base64_decode(raw_b64).unwrap();
                let dec = decode_transaction(&wire).unwrap();
                let sig_b58 = bs58::encode(dec.signatures[0]).into_string();
                self.sent_txs.lock().unwrap().push(wire);
                self.landed_sigs.lock().unwrap().push(sig_b58.clone());
                json!(sig_b58)
            }
            "getSignatureStatuses" => {
                let sigs = params
                    .first()
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let landed = self.landed_sigs.lock().unwrap();
                let vals: Vec<Value> = sigs
                    .iter()
                    .map(|s| {
                        let ss = s.as_str().unwrap_or("");
                        if landed.iter().any(|l| l == ss) {
                            json!({
                                "slot": 101u64,
                                "confirmations": null,
                                "err": null,
                                "confirmationStatus": "finalized",
                            })
                        } else {
                            Value::Null
                        }
                    })
                    .collect();
                json!({ "context": { "slot": 101u64 }, "value": vals })
            }
            "getMultipleAccounts" => {
                let keys = params[0].as_array().cloned().unwrap_or_default();
                let mut vals = Vec::new();
                for k in keys {
                    let pk = Pubkey::from_base58(k.as_str().unwrap()).unwrap();
                    if pk == well_known::sysvar_clock() {
                        let mut clk = vec![0u8; 40];
                        clk[0..8].copy_from_slice(&100u64.to_le_bytes());
                        clk[32..40].copy_from_slice(&self.clock_utc.to_le_bytes());
                        vals.push(json!({
                            "data": [b64_encode(&clk), "base64"],
                            "executable": false,
                            "lamports": 1u64,
                            "owner": "Sysvar1111111111111111111111111111111111111",
                            "rentEpoch": 0,
                        }));
                    } else if let Some((owner, data)) = map.get(&pk) {
                        vals.push(json!({
                            "data": [b64_encode(data), "base64"],
                            "executable": false,
                            "lamports": 10_000_000u64,
                            "owner": owner.to_base58(),
                            "rentEpoch": 0,
                        }));
                    } else {
                        vals.push(json!({
                            "data": ["", "base64"],
                            "executable": false,
                            "lamports": 10 * LAMPORTS_PER_SOL,
                            "owner": well_known::SYSTEM_PROGRAM.to_base58(),
                            "rentEpoch": 0,
                        }));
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

struct MockRecoveryWallet {
    sweep_calls: AtomicUsize,
    fail_sweep: AtomicBool,
}

impl MockRecoveryWallet {
    fn new(fail_sweep: bool) -> Self {
        Self {
            sweep_calls: AtomicUsize::new(0),
            fail_sweep: AtomicBool::new(fail_sweep),
        }
    }
}

impl HostWalletCallback for MockRecoveryWallet {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        Ok(500_050)
    }
    fn is_chain_paused(&self) -> CommonResult<bool> {
        Ok(false)
    }
    fn get_receive_address(&self) -> CommonResult<String> {
        Ok("ZPH_RECOVER_ADDR".into())
    }
    fn estimate_fee(&self, _amount: u64) -> CommonResult<u64> {
        Ok(10_000_000)
    }
    fn send_to_split_address(
        &self,
        _split: CommonSplitAddress,
        _asset_type: String,
        _amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        Err(CommonError::Refused {
            message: "recovered wallet never sends new locks".into(),
        })
    }
    fn check_lock_output(&self, _req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        Ok(CommonLockVerdict::NotFound)
    }
    fn sweep_split_output(&self, _request: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.sweep_calls.fetch_add(1, Ordering::SeqCst);
        if self.fail_sweep.load(Ordering::SeqCst) {
            return Err(CommonError::Rpc {
                message: "simulated target daemon sweep failure".into(),
            });
        }
        Ok(CommonSweepReceipt {
            tx_hashes: vec!["zph_sweep_tx_deadbeef01".into()],
            amount: 50_000_000_000_000,
            fee: 10_000_000,
            remaining_balance: Some(0),
        })
    }
}

impl HostWalletTwoPhaseCallback for MockRecoveryWallet {
    fn build_split_lock(
        &self,
        _split: CommonSplitAddress,
        _asset_type: String,
        _amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        Err(CommonError::Refused {
            message: "unused".into(),
        })
    }
    fn relay_lock(&self, _built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        Err(CommonError::Refused {
            message: "unused".into(),
        })
    }
    fn own_outgoing_to_split(
        &self,
        _split: CommonSplitAddress,
        _asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
        Ok(CommonOwnOutgoing::NotFound)
    }
    fn sweep_confirmed(
        &self,
        _tx_hashes: Vec<String>,
        _min_conf: u32,
    ) -> CommonResult<Option<String>> {
        Ok(None)
    }
    fn incoming_amounts_for_split(
        &self,
        _split: CommonSplitAddress,
        _view_secret_hex: String,
        _restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        Ok(Vec::new())
    }
}

fn b64_encode(input: &[u8]) -> String {
    parnote_sdk_core::rpc::quorum::base64_encode(input)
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

#[allow(clippy::too_many_arguments)]
fn encode_escrow_full_raw(
    terms: &SwapTerms,
    program_id: &Pubkey,
    df: u64,
    status: Status,
    flags: u8,
    open_ts: i64,
    t_claim_deadline: i64,
    revealed: [u8; 32],
) -> Vec<u8> {
    let addrs = terms.addresses(program_id);
    let mut b = vec![0u8; 400];
    b[0] = 1; // kind = Full
    b[1] = 3; // version = 3
    b[2] = status as u8;
    b[3] = flags;
    b[4] = addrs.state_bump;
    b[5] = addrs.vault_bump;
    b[8..40].copy_from_slice(&addrs.terms_hash);
    b[40..72].copy_from_slice(terms.alice_refund_auth.as_bytes());
    b[72..104].copy_from_slice(terms.bob_claim_auth.as_bytes());
    b[104..136].copy_from_slice(&terms.S_a);
    b[136..168].copy_from_slice(&terms.S_b);
    b[168..200].copy_from_slice(&terms.U_a);
    b[200..232].copy_from_slice(&terms.U_b);
    b[232..248].copy_from_slice(&terms.alice_salt);
    b[248..264].copy_from_slice(&terms.bob_salt);
    b[264..272].copy_from_slice(&terms.zeph_height_hint.to_le_bytes());
    b[272..280].copy_from_slice(&terms.payout_amount.to_le_bytes());
    b[280..288].copy_from_slice(&df.to_le_bytes());
    b[288..296].copy_from_slice(&terms.claim_stipend.to_le_bytes());
    b[296..304].copy_from_slice(&open_ts.to_le_bytes());
    b[304..312].copy_from_slice(&terms.t0.to_le_bytes());
    b[312..320].copy_from_slice(&terms.t_ready_deadline.to_le_bytes());
    b[320..328].copy_from_slice(&terms.t2.to_le_bytes());
    b[328..332].copy_from_slice(&terms.claim_window.to_le_bytes());
    b[332..336].copy_from_slice(&terms.integrator_id.to_le_bytes());
    b[336..344].copy_from_slice(&t_claim_deadline.to_le_bytes());
    b[344..376].copy_from_slice(&revealed);
    b[384..400].copy_from_slice(&terms.asset_chain_tag.0);
    b
}

#[test]
fn standalone_seed_only_recovery_url_hardening_real_sweep_real_settle_and_live_execution() {
    // C-09: Reject < 2 RPCs, same registrable host_key subdomains, and public http:// even with allow_private_urls!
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
                "https://rpc2.example.com/b".into()
            ],
            false
        )
        .unwrap_err()
        .code,
        "DUPLICATE_RPC_OPERATORS"
    );
    assert_eq!(
        validate_recovery_url("http://rpc.example.com", true)
            .unwrap_err()
            .code,
        "INSECURE_PUBLIC_HTTP"
    );
    assert!(validate_recovery_url("http://127.0.0.1:8899", true).is_ok());
    assert!(validate_recovery_url("http://parnoteabcd1234.onion", false).is_ok());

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

    // Swap 1 (index 2): Settled Claimed -> Alice sweeps ZPH (`CommonRecoveryPlan::Sweep`)
    let terms_sweep = SwapTerms {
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
        integrator_id: 0x8001_E240,
    };
    let addrs_sweep = terms_sweep.addresses(&esc_id);
    let mut settled = vec![0u8; 220];
    settled[0] = 2;
    settled[1] = 3;
    settled[2] = Status::Claimed as u8;
    settled[3] = 0x03;
    settled[4] = addrs_sweep.state_bump;
    settled[5] = addrs_sweep.vault_bump;
    settled[8..16].copy_from_slice(&1_900_005_000i64.to_le_bytes());
    settled[16..24].copy_from_slice(&500_000u64.to_le_bytes());
    settled[24..56].copy_from_slice(terms_sweep.alice_refund_auth.as_bytes());
    settled[56..88].copy_from_slice(terms_sweep.bob_claim_auth.as_bytes());
    settled[88..104].copy_from_slice(&alice_salt);
    settled[104..136].copy_from_slice(&terms_sweep.U_b);
    settled[136..168].copy_from_slice(&sc_b.s.to_bytes());
    settled[168..184].copy_from_slice(&terms_sweep.asset_chain_tag.0);
    settled[184..216].copy_from_slice(&terms_sweep.S_b);
    settled[216..220].copy_from_slice(&terms_sweep.integrator_id.to_le_bytes());

    let mut accounts = BTreeMap::new();
    for (k, v) in make_program_accounts(pool_id, pool_elf) {
        accounts.insert(k, v);
    }
    for (k, v) in make_program_accounts(esc_id, esc_elf) {
        accounts.insert(k, v);
    }
    accounts.insert(addrs_sweep.state, (esc_id, settled));

    let rpc = Arc::new(MockRecoveryRpc::new(accounts.clone(), 1_900_000_000));
    let clock = Arc::new(FixedClock::new(1_900_000_000));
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

    let wallet_dir_tmp = tempfile::tempdir().unwrap();
    let wallet_dir_path = wallet_dir_tmp.path().join("recover_wallet");
    let base_cfg = RecoveryConfig {
        cluster: RecoveryCluster::Devnet,
        rpc_urls: vec![
            "https://op1.example.com".into(),
            "https://op2.example.org".into(),
        ],
        second_target_daemon_url: None,
        unsafe_single_target_daemon: false,
        target_daemon_url: "http://127.0.0.1:17767".into(),
        target_wallet_rpc_url: Some("http://127.0.0.1:17768".into()),
        ephemeral_wallet_rpc_url: Some("http://127.0.0.1:17769".into()),
        wallet_dir: Some(wallet_dir_path),
        target_destination: "ZPH_DEST_ADDR".into(),
        settle_destination: None,
        gap_limit: 5,
        execute_settle: false,
        execute_sweep: false,
        follow: false,
        max_wait_secs: Some(0),
        follow_poll_ms: 10,
        confirm_timeout_secs: 2,
        confirm_poll_ms: 10,
        allow_private_urls: true,
        devnet_pins: Some(pins.clone()),
        guards: FundMoveGuards::default(),
    };
    let alice_hex = hex::encode(alice_root.as_bytes());

    // C-02: Mainnet cluster MUST fail cleanly (no Phase 5 pins yet) and never emit "mainnet-pinned-escrow"
    let mut mainnet_cfg = base_cfg.clone();
    mainnet_cfg.cluster = RecoveryCluster::Mainnet;
    mainnet_cfg.devnet_pins = None;
    assert!(
        run_seed_only_recovery(
            &mainnet_cfg,
            &alice_hex,
            Some(rpc.clone()),
            Some(clock.clone()),
            false,
        )
        .is_err()
    );

    // 1. Default read-only scan with gap_limit=5 finds index 2 cleanly and NEVER executes!
    let ro = run_seed_only_recovery(
        &base_cfg,
        &alice_hex,
        Some(rpc.clone()),
        Some(clock.clone()),
        false,
    )
    .unwrap();
    assert_eq!(ro.mode, "read_only");
    assert_eq!(ro.escrow_program_id, esc_id.to_base58());
    assert!(!ro.maker_dependency);
    assert!(!ro.registry_dependency);
    assert!(!ro.mirror_dependency);
    assert_eq!(ro.found_count, 1);
    assert_eq!(ro.items[0].key_index, 2);
    assert_eq!(ro.items[0].planned_action, "sweep");
    assert_eq!(
        ro.items[0].integrator_id, 0x8001_E240,
        "decoded from the settled layout"
    );
    assert!(!ro.items[0].executed);
    assert!(ro.items[0].tx_hashes.is_empty());

    // 2. Narrow gap_limit=2 stops after indices 0, 1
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

    // 3. Explicit --execute-sweep without --yes on non-TTY -> exit 5
    let mut exec_no_yes = base_cfg.clone();
    exec_no_yes.execute_sweep = true;
    let err_no_yes = run_seed_only_recovery(
        &exec_no_yes,
        &alice_hex,
        Some(rpc.clone()),
        Some(clock.clone()),
        false,
    )
    .unwrap_err();
    assert_eq!(
        err_no_yes.exit_code,
        CliExitCode::ConfirmationRequired,
        "unexpected error: {err_no_yes:?}"
    );

    // 4. C-01: --execute-sweep when target daemon fails MUST return Err and NEVER lie executed=true!
    let mut exec_sweep_cfg = base_cfg.clone();
    exec_sweep_cfg.execute_sweep = true;
    exec_sweep_cfg.guards = FundMoveGuards {
        yes: true,
        max_amount: Some(LAMPORTS_PER_SOL),
        expected_escrow_program: Some(esc_id.to_base58()),
        expected_deployer_fee_bps: Some(50),
    };
    let failing_wallet = Arc::new(MockRecoveryWallet::new(true));
    let sweep_fail = run_seed_only_recovery_with_wallet(
        &exec_sweep_cfg,
        &alice_hex,
        Some(rpc.clone()),
        Some(clock.clone()),
        Some(failing_wallet.clone()),
        Some(failing_wallet.clone()),
        false,
    )
    .unwrap_err();
    assert_eq!(sweep_fail.code, "TARGET_SWEEP_EXECUTION_FAILED");
    assert_eq!(failing_wallet.sweep_calls.load(Ordering::SeqCst), 1);

    // 5. C-01: --execute-sweep with working mock wallet ACTUALLY invokes sweep_split_output & records tx_hash!
    let ok_wallet = Arc::new(MockRecoveryWallet::new(false));
    let sweep_ok = run_seed_only_recovery_with_wallet(
        &exec_sweep_cfg,
        &alice_hex,
        Some(rpc.clone()),
        Some(clock.clone()),
        Some(ok_wallet.clone()),
        Some(ok_wallet.clone()),
        false,
    )
    .unwrap();
    assert_eq!(ok_wallet.sweep_calls.load(Ordering::SeqCst), 1);
    assert!(sweep_ok.items[0].executed);
    assert_eq!(sweep_ok.items[0].tx_hashes, vec!["zph_sweep_tx_deadbeef01"]);

    // 6. C-01: Real `--execute-settle` signs & broadcasts real `settle_public` tx over mock RPC!
    let terms_settle = SwapTerms {
        asset_chain_tag: AssetChainTag::new("zephyr:ZPH").unwrap(),
        alice_refund_auth: address(&alice_root.alice_refund_auth(0)),
        bob_claim_auth: address(&bob_root.bob_claim_auth(1)),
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
        integrator_id: 0,
    };
    let addrs_settle = terms_settle.addresses(&esc_id);
    let df = deployer_fee(terms_settle.payout_amount, 50).unwrap();
    let full_refunded = encode_escrow_full_raw(
        &terms_settle,
        &esc_id,
        df,
        Status::Refunded,
        0x00, // vault_settled == false -> CommonRecoveryPlan::Settle!
        1_900_000_000,
        0,
        sc_a.s.to_bytes(),
    );
    let mut settle_accounts = BTreeMap::new();
    for (k, v) in make_program_accounts(pool_id, pool_elf) {
        settle_accounts.insert(k, v);
    }
    for (k, v) in make_program_accounts(esc_id, esc_elf) {
        settle_accounts.insert(k, v);
    }
    settle_accounts.insert(addrs_settle.state, (esc_id, full_refunded));

    let settle_rpc = Arc::new(MockRecoveryRpc::new(settle_accounts, 1_900_000_000));
    let mut exec_settle_cfg = base_cfg.clone();
    exec_settle_cfg.execute_settle = true;
    exec_settle_cfg.gap_limit = 2;
    exec_settle_cfg.guards = FundMoveGuards {
        yes: true,
        max_amount: Some(LAMPORTS_PER_SOL),
        expected_escrow_program: Some(esc_id.to_base58()),
        expected_deployer_fee_bps: Some(50),
    };

    // When broadcast fails, MUST return Err and NEVER lie executed=true!
    settle_rpc.fail_send.store(true, Ordering::SeqCst);
    let fail_settle = run_seed_only_recovery_with_wallet(
        &exec_settle_cfg,
        &alice_hex,
        Some(settle_rpc.clone()),
        Some(clock.clone()),
        Some(ok_wallet.clone()),
        Some(ok_wallet.clone()),
        false,
    )
    .unwrap_err();
    assert_eq!(fail_settle.code, "SETTLE_BROADCAST_REJECTED");
    assert!(settle_rpc.sent_txs.lock().unwrap().is_empty());

    // When broadcast succeeds, real `settle_public` (0x06) tx is signed, broadcast, and confirmed!
    settle_rpc.fail_send.store(false, Ordering::SeqCst);
    let ok_settle = run_seed_only_recovery_with_wallet(
        &exec_settle_cfg,
        &alice_hex,
        Some(settle_rpc.clone()),
        Some(clock.clone()),
        Some(ok_wallet.clone()),
        Some(ok_wallet.clone()),
        false,
    )
    .unwrap();
    assert_eq!(ok_settle.found_count, 1);
    assert_eq!(ok_settle.items[0].planned_action, "settle");
    assert!(ok_settle.items[0].executed);
    assert_eq!(ok_settle.items[0].tx_hashes.len(), 1);
    let sent = settle_rpc.sent_txs.lock().unwrap();
    assert!(
        !sent.is_empty(),
        "real sendTransaction must have been invoked for settle_public"
    );
    let decoded_tx = decode_transaction(&sent[0]).unwrap();
    assert!(
        decoded_tx
            .instructions
            .iter()
            .any(
                |ix| decoded_tx.static_keys[ix.program_id_index as usize] == esc_id
                    && ix.data.first() == Some(&0x06)
            ),
        "broadcast tx must contain settle_public (0x06) instruction"
    );

    // 7. C-01: Live recovered-party swap (`Status::Open` past `t2`) steps via recover_swap_session & broadcasts refund (0x03)!
    let full_open_expired = encode_escrow_full_raw(
        &terms_settle,
        &esc_id,
        df,
        Status::Open,
        0x00,
        1_900_000_000,
        0,
        [0u8; 32],
    );
    let mut live_accounts = BTreeMap::new();
    for (k, v) in make_program_accounts(pool_id, pool_elf) {
        live_accounts.insert(k, v);
    }
    for (k, v) in make_program_accounts(esc_id, esc_elf) {
        live_accounts.insert(k, v);
    }
    live_accounts.insert(addrs_settle.state, (esc_id, full_open_expired));
    let refund_ts = terms_settle.t_ready_deadline + 600;
    let live_rpc = Arc::new(MockRecoveryRpc::new(live_accounts, refund_ts));
    let live_clock = Arc::new(FixedClock::new(refund_ts));
    let live_res = run_seed_only_recovery_with_wallet(
        &exec_settle_cfg,
        &alice_hex,
        Some(live_rpc.clone()),
        Some(live_clock),
        Some(ok_wallet.clone()),
        Some(ok_wallet.clone()),
        false,
    )
    .unwrap();
    assert_eq!(live_res.found_count, 1);
    assert!(live_res.items[0].planned_action.starts_with("live("));
    assert!(
        live_res.items[0].executed,
        "expired Live swap must execute recovered-party refund; note={}",
        live_res.items[0].execution_note
    );
    assert!(
        !live_rpc.sent_txs.lock().unwrap().is_empty(),
        "Live recovery must broadcast real refund tx"
    );
}

#[test]
fn r2_m2_p2_02_interactive_tty_still_enforces_provided_safety_veto_guards() {
    let actual = FundMoveActual {
        amount_lamports: 2 * LAMPORTS_PER_SOL,
        escrow_program: "EscrowProg111111111111111111111111111111111".into(),
        deployer_fee_bps: 50,
    };

    // 1. User types exact "yes" on TTY, but --max-amount is exceeded -> SafetyVeto (exit 3)!
    let mut yes_in = Cursor::new(b"yes\n".to_vec());
    let err_amt = FundMoveGuards {
        yes: false,
        max_amount: Some(LAMPORTS_PER_SOL),
        expected_escrow_program: None,
        expected_deployer_fee_bps: None,
    }
    .enforce_with_reader(&actual, true, Some(&mut yes_in))
    .unwrap_err();
    assert_eq!(err_amt.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(err_amt.code, "MAX_AMOUNT_EXCEEDED");

    // 2. User types exact "yes" on TTY, but --expected-escrow-program mismatches -> SafetyVeto!
    let mut yes_in2 = Cursor::new(b"yes\n".to_vec());
    let err_prog = FundMoveGuards {
        yes: false,
        max_amount: None,
        expected_escrow_program: Some("WrongEscrow11111111111111111111111111111111".into()),
        expected_deployer_fee_bps: None,
    }
    .enforce_with_reader(&actual, true, Some(&mut yes_in2))
    .unwrap_err();
    assert_eq!(err_prog.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(err_prog.code, "ESCROW_PROGRAM_MISMATCH");

    // 3. User types exact "yes" on TTY, but --expected-deployer-fee-bps mismatches -> SafetyVeto!
    let mut yes_in3 = Cursor::new(b"yes\n".to_vec());
    let err_bps = FundMoveGuards {
        yes: false,
        max_amount: None,
        expected_escrow_program: None,
        expected_deployer_fee_bps: Some(5),
    }
    .enforce_with_reader(&actual, true, Some(&mut yes_in3))
    .unwrap_err();
    assert_eq!(err_bps.exit_code, CliExitCode::SafetyVeto);
    assert_eq!(err_bps.code, "DEPLOYER_FEE_BPS_MISMATCH");

    // 4. User types exact "yes" on TTY and all provided guards match -> Ok(())!
    let mut yes_in4 = Cursor::new(b"yes\n".to_vec());
    FundMoveGuards {
        yes: false,
        max_amount: Some(2 * LAMPORTS_PER_SOL),
        expected_escrow_program: Some(actual.escrow_program.clone()),
        expected_deployer_fee_bps: Some(50),
    }
    .enforce_with_reader(&actual, true, Some(&mut yes_in4))
    .unwrap();
}

#[test]
fn r2_m2_p1_01_ephemeral_wallet_rpc_required_disjoint_and_incoming_amounts_for_split() {
    let pool_id = Pubkey([0x11; 32]);
    let esc_id = Pubkey([0x22; 32]);
    let pool_elf = b"parnote-pool-r2-eph";
    let esc_elf = b"parnote-escrow-r2-eph";
    let fee_rec = Pubkey([0x33; 32]);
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
    let alice_hex = hex::encode(WalletRoot::from_bytes([0x62; 64]).as_bytes());
    let mut cfg = RecoveryConfig {
        cluster: RecoveryCluster::Devnet,
        rpc_urls: vec![
            "https://op1.example.com".into(),
            "https://op2.example.org".into(),
        ],
        second_target_daemon_url: None,
        unsafe_single_target_daemon: false,
        target_daemon_url: "http://127.0.0.1:17767".into(),
        target_wallet_rpc_url: Some("http://127.0.0.1:17768".into()),
        ephemeral_wallet_rpc_url: None,
        wallet_dir: None,
        target_destination: "ZPH_DEST_ADDR".into(),
        settle_destination: None,
        gap_limit: 2,
        execute_settle: false,
        execute_sweep: true,
        follow: false,
        max_wait_secs: Some(0),
        follow_poll_ms: 10,
        confirm_timeout_secs: 2,
        confirm_poll_ms: 10,
        allow_private_urls: true,
        devnet_pins: Some(pins),
        guards: FundMoveGuards::default(),
    };

    // 1. --execute-sweep without --ephemeral-wallet-rpc -> MISSING_EPHEMERAL_WALLET_RPC!
    let err_missing = run_seed_only_recovery(&cfg, &alice_hex, None, None, false).unwrap_err();
    assert_eq!(err_missing.code, "MISSING_EPHEMERAL_WALLET_RPC");

    // 2. --ephemeral-wallet-rpc equal to --target-wallet-rpc -> EPHEMERAL_WALLET_RPC_NOT_DISJOINT!
    cfg.ephemeral_wallet_rpc_url = Some("http://127.0.0.1:17768/".into());
    let err_dup_wallet = run_seed_only_recovery(&cfg, &alice_hex, None, None, false).unwrap_err();
    assert_eq!(err_dup_wallet.code, "EPHEMERAL_WALLET_RPC_NOT_DISJOINT");

    // 3. --ephemeral-wallet-rpc equal to --target-daemon -> EPHEMERAL_WALLET_RPC_NOT_DISJOINT!
    cfg.ephemeral_wallet_rpc_url = Some("http://127.0.0.1:17767".into());
    let err_dup_daemon = run_seed_only_recovery(&cfg, &alice_hex, None, None, false).unwrap_err();
    assert_eq!(err_dup_daemon.code, "EPHEMERAL_WALLET_RPC_NOT_DISJOINT");

    // 4. N-C3: LiveRecoveryWallet2::incoming_amounts_for_split queries ephemeral view wallet!
    let alice_root = WalletRoot::from_bytes([0x63; 64]);
    let bob_root = WalletRoot::from_bytes([0x73; 64]);
    let sc_a = SwapScalars::derive(
        SwapRole::Alice,
        &alice_root.swap_seed().0,
        &esc_id.0,
        &[0x11; 16],
    )
    .unwrap();
    let sc_b = SwapScalars::derive(
        SwapRole::Bob,
        &bob_root.swap_seed().0,
        &esc_id.0,
        &[0x22; 16],
    )
    .unwrap();
    let v = parnote_sdk_core::crypto::ed25519::view_key(
        &sc_b.u,
        &sc_a.view_pub(),
        &sc_a.view_pub(),
        &sc_b.view_pub(),
    )
    .unwrap();
    let s_sum =
        parnote_sdk_core::crypto::ed25519::split_sum(&sc_a.spend_pub(), &sc_b.spend_pub()).unwrap();
    let core_split = parnote_sdk_core::wallet::SplitAddress::for_prefix(0x12, s_sum, &v).unwrap();
    let split_addr = core_split.address.clone();

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let eph_addr = listener.local_addr().unwrap();
    let methods_seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let methods_srv = Arc::clone(&methods_seen);
    let expected_addr = split_addr.clone();

    let srv_handle = std::thread::spawn(move || {
        for _ in 0..7 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut content_len: usize = 0;
            loop {
                let mut line = String::new();
                let n = std::io::BufRead::read_line(&mut reader, &mut line).unwrap();
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body_buf = vec![0u8; content_len];
            std::io::Read::read_exact(&mut reader, &mut body_buf).unwrap();
            let req_json: Value = serde_json::from_slice(&body_buf).unwrap();
            let method = req_json["method"].as_str().unwrap_or("").to_string();
            let id = req_json.get("id").cloned().unwrap_or(json!(1));
            methods_srv.lock().unwrap().push(method.clone());

            let result = match method.as_str() {
                "generate_from_keys" => {
                    assert_eq!(
                        req_json["params"]["filename"].as_str(),
                        Some(""),
                        "Carbon S2 M-03: generate_from_keys must pass empty filename so no wallet file is written to disk"
                    );
                    json!({ "address": expected_addr })
                }
                "get_address" => json!({ "address": expected_addr }),
                "refresh" => json!({ "blocks_fetched": 10 }),
                "incoming_transfers" => json!({
                    "transfers": [
                        { "amount": 50_000_000_000_000u64, "asset_type": "ZPH" },
                        { "amount": 99_000_000_000_000u64, "asset_type": "ZSD" },
                        { "amount": 77_000_000_000_000u64, "asset_type": "XMR" },
                        { "amount": 66_000_000_000_000u64, "asset_type": "zys" }
                    ]
                }),
                "get_transfers" => json!({
                    "in": [{ "amount": 50_000_000_000_000u64, "asset_type": "ZPH" }],
                    "pool": [{ "amount": 12_500_000_000_000u64, "asset_type": "ZPH" }]
                }),
                "close_wallet" => json!({}),
                other => panic!("unexpected ephemeral RPC method: {other}"),
            };
            let resp_body =
                serde_json::to_string(&json!({ "jsonrpc": "2.0", "id": id, "result": result }))
                    .unwrap();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(http.as_bytes()).unwrap();
        }
    });

    let live_w = LiveRecoveryWallet2::new(
        "http://127.0.0.1:17767",
        Some("http://127.0.0.1:17768"),
        &format!("http://{eph_addr}"),
    )
    .unwrap();
    let amounts = live_w
        .incoming_amounts_for_split(
            CommonSplitAddress::from_core(&core_split),
            hex::encode(v.as_bytes()),
            500_000,
        )
        .unwrap();
    srv_handle.join().unwrap();
    // Phase 3.5b: candidates come from every enabled Zephyr asset (ZSD here);
    // the lock itself is re-verified under the swap's exact asset afterwards.
    // Outputs of any other asset string (XMR, lowercase zys) are never candidates.
    assert_eq!(
        amounts,
        vec![12_500_000_000_000, 50_000_000_000_000, 99_000_000_000_000]
    );
    assert_eq!(
        *methods_seen.lock().unwrap(),
        vec![
            "generate_from_keys",
            "get_address",
            "refresh",
            "incoming_transfers",
            "get_transfers",
            "get_address",
            "close_wallet",
        ]
    );
}

#[test]
fn r2_m2_p1_03_finalized_quorum_polling_and_per_item_error_preservation() {
    use std::time::Duration;

    // 1. confirm_signature_on_rpcs MUST reject "confirmed"-only & single-"finalized",
    //    and MUST poll until >= 2 distinct operators report "finalized"!
    struct PhasedStatusTransport {
        calls: AtomicUsize,
        mode: &'static str,
    }
    impl HostHttpTransportCallback for PhasedStatusTransport {
        fn get(
            &self,
            _url: String,
            _headers: Vec<CommonHttpHeader>,
        ) -> CommonResult<CommonHttpResponse> {
            Err(CommonError::Rpc {
                message: "unexpected GET".into(),
            })
        }
        fn post(
            &self,
            url: String,
            _headers: Vec<CommonHttpHeader>,
            _body: Vec<u8>,
        ) -> CommonResult<CommonHttpResponse> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            let status_val = match self.mode {
                "confirmed_only" => json!({
                    "slot": 100u64,
                    "err": null,
                    "confirmationStatus": "confirmed",
                }),
                "one_finalized_one_confirmed" => {
                    if url.contains("op1.") {
                        json!({ "slot": 100u64, "err": null, "confirmationStatus": "finalized" })
                    } else {
                        json!({ "slot": 100u64, "err": null, "confirmationStatus": "confirmed" })
                    }
                }
                "delayed_quorum" => {
                    // Calls 0..2 (poll 1): both "confirmed"
                    // Calls 2..4 (poll 2): op1 "finalized", op2 "confirmed"
                    // Calls 4..6 (poll 3): both "finalized" -> succeeds!
                    if n < 2 {
                        json!({ "slot": 100u64, "err": null, "confirmationStatus": "confirmed" })
                    } else if n < 4 {
                        if url.contains("op1.") {
                            json!({ "slot": 101u64, "err": null, "confirmationStatus": "finalized" })
                        } else {
                            json!({ "slot": 101u64, "err": null, "confirmationStatus": "confirmed" })
                        }
                    } else {
                        json!({ "slot": 102u64, "err": null, "confirmationStatus": "finalized" })
                    }
                }
                "on_chain_err" => json!({
                    "slot": 100u64,
                    "err": { "InstructionError": [0, "Custom(1)"] },
                    "confirmationStatus": "confirmed",
                }),
                _ => Value::Null,
            };
            Ok(CommonHttpResponse {
                status: 200,
                body: serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "context": { "slot": 102u64 }, "value": [status_val] },
                }))
                .unwrap(),
                retry_after_s: None,
            })
        }
    }

    let rpcs = vec![
        "https://op1.example.com".to_string(),
        "https://op2.example.org".to_string(),
    ];

    // Confirmed-only on both RPCs -> MUST FAIL (SETTLE_TX_UNFINALIZED)!
    let t_conf: Arc<dyn HostHttpTransportCallback> = Arc::new(PhasedStatusTransport {
        calls: AtomicUsize::new(0),
        mode: "confirmed_only",
    });
    let err_conf = confirm_signature_on_rpcs(
        &rpcs,
        Some(&t_conf),
        "SigTest111",
        Duration::from_millis(40),
        Duration::from_millis(10),
    )
    .unwrap_err();
    assert_eq!(err_conf.code, "SETTLE_TX_UNFINALIZED");

    // 1 finalized + 1 confirmed -> MUST FAIL (quorum requires >= 2 distinct finalized operators)!
    let t_one: Arc<dyn HostHttpTransportCallback> = Arc::new(PhasedStatusTransport {
        calls: AtomicUsize::new(0),
        mode: "one_finalized_one_confirmed",
    });
    let err_one = confirm_signature_on_rpcs(
        &rpcs,
        Some(&t_one),
        "SigTest222",
        Duration::from_millis(40),
        Duration::from_millis(10),
    )
    .unwrap_err();
    assert_eq!(err_one.code, "SETTLE_TX_UNFINALIZED");

    // On-chain err -> immediate SETTLE_TX_FAILED_ON_CHAIN!
    let t_err: Arc<dyn HostHttpTransportCallback> = Arc::new(PhasedStatusTransport {
        calls: AtomicUsize::new(0),
        mode: "on_chain_err",
    });
    let err_chain = confirm_signature_on_rpcs(
        &rpcs,
        Some(&t_err),
        "SigTest333",
        Duration::from_secs(2),
        Duration::from_millis(10),
    )
    .unwrap_err();
    assert_eq!(err_chain.code, "SETTLE_TX_FAILED_ON_CHAIN");

    // Delayed finalized quorum -> polls across 3 rounds and succeeds!
    let delayed = Arc::new(PhasedStatusTransport {
        calls: AtomicUsize::new(0),
        mode: "delayed_quorum",
    });
    let t_delayed: Arc<dyn HostHttpTransportCallback> = delayed.clone();
    confirm_signature_on_rpcs(
        &rpcs,
        Some(&t_delayed),
        "SigTest444",
        Duration::from_secs(2),
        Duration::from_millis(5),
    )
    .unwrap();
    assert!(
        delayed.calls.load(Ordering::SeqCst) >= 6,
        "must have polled across backoff rounds until 2 distinct finalized operators agreed"
    );

    // 2. Per-item error preservation: item 1 sweeps OK, item 2 fails -> report preserves item 1 tx_hash!
    struct FailSecondSweepWallet {
        calls: AtomicUsize,
    }
    impl HostWalletCallback for FailSecondSweepWallet {
        fn get_chain_tip(&self) -> CommonResult<u64> {
            Ok(500_050)
        }
        fn is_chain_paused(&self) -> CommonResult<bool> {
            Ok(false)
        }
        fn get_receive_address(&self) -> CommonResult<String> {
            Ok("ZPH_DEST".into())
        }
        fn estimate_fee(&self, _: u64) -> CommonResult<u64> {
            Ok(10_000)
        }
        fn send_to_split_address(
            &self,
            _: CommonSplitAddress,
            _: String,
            _: u64,
        ) -> CommonResult<CommonLockReceipt> {
            Err(CommonError::Refused {
                message: "unused".into(),
            })
        }
        fn check_lock_output(&self, _: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
            Ok(CommonLockVerdict::NotFound)
        }
        fn sweep_split_output(&self, _: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                Ok(CommonSweepReceipt {
                    tx_hashes: vec!["zph_preserved_sweep_tx_01".into()],
                    amount: 50_000_000_000_000,
                    fee: 10_000,
                    remaining_balance: Some(0),
                })
            } else {
                Err(CommonError::Rpc {
                    message: "simulated failure on item 2".into(),
                })
            }
        }
    }

    let pool_id = Pubkey([0x11; 32]);
    let esc_id = Pubkey([0x22; 32]);
    let pool_elf = b"parnote-pool-r2-preserve";
    let esc_elf = b"parnote-escrow-r2-preserve";
    let fee_rec = Pubkey([0x33; 32]);
    let alice_root = WalletRoot::from_bytes([0x64; 64]);
    let bob_root = WalletRoot::from_bytes([0x74; 64]);

    let mut accounts = BTreeMap::new();
    for (k, v) in make_program_accounts(pool_id, pool_elf) {
        accounts.insert(k, v);
    }
    for (k, v) in make_program_accounts(esc_id, esc_elf) {
        accounts.insert(k, v);
    }
    for idx in 0..2u32 {
        let a_salt = [0xA0 + idx as u8; 16];
        let b_salt = [0xB0 + idx as u8; 16];
        let sc_a = SwapScalars::derive(
            SwapRole::Alice,
            &alice_root.swap_seed().0,
            &esc_id.0,
            &a_salt,
        )
        .unwrap();
        let sc_b = SwapScalars::derive(SwapRole::Bob, &bob_root.swap_seed().0, &esc_id.0, &b_salt)
            .unwrap();
        let terms = SwapTerms {
            asset_chain_tag: AssetChainTag::new("zephyr:ZPH").unwrap(),
            alice_refund_auth: address(&alice_root.alice_refund_auth(idx)),
            bob_claim_auth: address(&bob_root.bob_claim_auth(idx)),
            S_a: sc_a.spend_pub(),
            S_b: sc_b.spend_pub(),
            U_a: sc_a.view_pub(),
            U_b: sc_b.view_pub(),
            alice_salt: a_salt,
            bob_salt: b_salt,
            zeph_height_hint: 500_000,
            payout_amount: LAMPORTS_PER_SOL,
            claim_stipend: 20_000_000,
            target_amount: 50_000_000_000_000,
            t0: 1_900_001_000,
            t_ready_deadline: 1_900_006_000,
            t2: 1_900_030_000,
            claim_window: 3_600,
            target_min_conf: 20,
            integrator_id: 0,
        };
        let addrs = terms.addresses(&esc_id);
        let mut settled = vec![0u8; 220];
        settled[0] = 2;
        settled[1] = 3;
        settled[2] = Status::Claimed as u8;
        settled[3] = 0x03;
        settled[4] = addrs.state_bump;
        settled[5] = addrs.vault_bump;
        settled[8..16].copy_from_slice(&1_900_005_000i64.to_le_bytes());
        settled[16..24].copy_from_slice(&500_000u64.to_le_bytes());
        settled[24..56].copy_from_slice(terms.alice_refund_auth.as_bytes());
        settled[56..88].copy_from_slice(terms.bob_claim_auth.as_bytes());
        settled[88..104].copy_from_slice(&a_salt);
        settled[104..136].copy_from_slice(&terms.U_b);
        settled[136..168].copy_from_slice(&sc_b.s.to_bytes());
        settled[168..184].copy_from_slice(&terms.asset_chain_tag.0);
        settled[184..216].copy_from_slice(&terms.S_b);
        settled[216..220].copy_from_slice(&terms.integrator_id.to_le_bytes());
        accounts.insert(addrs.state, (esc_id, settled));
    }

    let rpc = Arc::new(MockRecoveryRpc::new(accounts, 1_900_000_000));
    let clock = Arc::new(FixedClock::new(1_900_000_000));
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
    let cfg = RecoveryConfig {
        cluster: RecoveryCluster::Devnet,
        rpc_urls: rpcs,
        second_target_daemon_url: None,
        unsafe_single_target_daemon: false,
        target_daemon_url: "http://127.0.0.1:17767".into(),
        target_wallet_rpc_url: Some("http://127.0.0.1:17768".into()),
        ephemeral_wallet_rpc_url: Some("http://127.0.0.1:17769".into()),
        wallet_dir: None,
        target_destination: "ZPH_DEST_ADDR".into(),
        settle_destination: None,
        gap_limit: 3,
        execute_settle: false,
        execute_sweep: true,
        follow: false,
        max_wait_secs: Some(0),
        follow_poll_ms: 10,
        confirm_timeout_secs: 2,
        confirm_poll_ms: 10,
        allow_private_urls: true,
        devnet_pins: Some(pins),
        guards: FundMoveGuards {
            yes: true,
            max_amount: Some(LAMPORTS_PER_SOL),
            expected_escrow_program: Some(esc_id.to_base58()),
            expected_deployer_fee_bps: Some(50),
        },
    };
    let w = Arc::new(FailSecondSweepWallet {
        calls: AtomicUsize::new(0),
    });
    let report = run_seed_only_recovery_with_wallet(
        &cfg,
        &hex::encode(alice_root.as_bytes()),
        Some(rpc),
        Some(clock),
        Some(w),
        None,
        false,
    )
    .expect("partial success MUST return report preserving earlier confirmed tx_hashes");
    assert_eq!(report.found_count, 2);
    assert_eq!(report.failed_count, 1);
    assert!(report.items[0].executed);
    assert_eq!(report.items[0].tx_hashes, vec!["zph_preserved_sweep_tx_01"]);
    assert!(report.items[0].error_code.is_none());
    assert!(!report.items[1].executed);
    assert_eq!(
        report.items[1].error_code.as_deref(),
        Some("TARGET_SWEEP_EXECUTION_FAILED")
    );
}

#[test]
fn r2_m2_p1_03_n_c1_n_c2_durable_wallet_dir_live_recovery_and_ready_alice_follow() {
    let pool_id = Pubkey([0x11; 32]);
    let esc_id = Pubkey([0x22; 32]);
    let pool_elf = b"parnote-pool-r2-nc1";
    let esc_elf = b"parnote-escrow-r2-nc1";
    let fee_rec = Pubkey([0x33; 32]);

    let alice_root = WalletRoot::from_bytes([0x65; 64]);
    let bob_root = WalletRoot::from_bytes([0x75; 64]);
    let a_salt = [0xC1; 16];
    let b_salt = [0xD1; 16];
    let sc_a = SwapScalars::derive(
        SwapRole::Alice,
        &alice_root.swap_seed().0,
        &esc_id.0,
        &a_salt,
    )
    .unwrap();
    let sc_b =
        SwapScalars::derive(SwapRole::Bob, &bob_root.swap_seed().0, &esc_id.0, &b_salt).unwrap();

    // Recovered Alice in Status::Ready (claim window still active -> Wait / NeedsUser, non-terminal!)
    let terms = SwapTerms {
        asset_chain_tag: AssetChainTag::new("zephyr:ZPH").unwrap(),
        alice_refund_auth: address(&alice_root.alice_refund_auth(0)),
        bob_claim_auth: address(&bob_root.bob_claim_auth(0)),
        S_a: sc_a.spend_pub(),
        S_b: sc_b.spend_pub(),
        U_a: sc_a.view_pub(),
        U_b: sc_b.view_pub(),
        alice_salt: a_salt,
        bob_salt: b_salt,
        zeph_height_hint: 500_000,
        payout_amount: LAMPORTS_PER_SOL,
        claim_stipend: 20_000_000,
        target_amount: 50_000_000_000_000,
        t0: 1_900_001_000,
        t_ready_deadline: 1_900_006_000,
        t2: 1_900_030_000,
        claim_window: 3_600,
        target_min_conf: 20,
        integrator_id: 0,
    };
    let addrs = terms.addresses(&esc_id);
    let df = deployer_fee(terms.payout_amount, 50).unwrap();
    let full_ready = encode_escrow_full_raw(
        &terms,
        &esc_id,
        df,
        Status::Ready,
        0x01, // stipend disbursed
        1_900_000_000,
        1_900_005_000, // t_claim_deadline still in future at now = 1_900_002_000!
        [0u8; 32],
    );

    let mut accounts = BTreeMap::new();
    for (k, v) in make_program_accounts(pool_id, pool_elf) {
        accounts.insert(k, v);
    }
    for (k, v) in make_program_accounts(esc_id, esc_elf) {
        accounts.insert(k, v);
    }
    accounts.insert(addrs.state, (esc_id, full_ready));

    let now_ts = 1_900_002_000;
    let rpc = Arc::new(MockRecoveryRpc::new(accounts, now_ts));
    let clock = Arc::new(FixedClock::new(now_ts));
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
    let ok_wallet = Arc::new(MockRecoveryWallet::new(false));

    // 1. Live recovery WITHOUT --wallet-dir MUST FAIL (MISSING_WALLET_DIR; never use /tmp)!
    let mut cfg = RecoveryConfig {
        cluster: RecoveryCluster::Devnet,
        rpc_urls: vec![
            "https://op1.example.com".into(),
            "https://op2.example.org".into(),
        ],
        second_target_daemon_url: None,
        unsafe_single_target_daemon: false,
        target_daemon_url: "http://127.0.0.1:17767".into(),
        target_wallet_rpc_url: Some("http://127.0.0.1:17768".into()),
        ephemeral_wallet_rpc_url: Some("http://127.0.0.1:17769".into()),
        wallet_dir: None,
        target_destination: "ZPH_DEST_ADDR".into(),
        settle_destination: None,
        gap_limit: 2,
        execute_settle: true,
        execute_sweep: false,
        follow: true,
        max_wait_secs: Some(1),
        follow_poll_ms: 25,
        confirm_timeout_secs: 2,
        confirm_poll_ms: 10,
        allow_private_urls: true,
        devnet_pins: Some(pins),
        guards: FundMoveGuards {
            yes: true,
            max_amount: Some(LAMPORTS_PER_SOL),
            expected_escrow_program: Some(esc_id.to_base58()),
            expected_deployer_fee_bps: Some(50),
        },
    };
    let err_no_dir = run_seed_only_recovery_with_wallet(
        &cfg,
        &hex::encode(alice_root.as_bytes()),
        Some(rpc.clone()),
        Some(clock.clone()),
        Some(ok_wallet.clone()),
        Some(ok_wallet.clone()),
        false,
    )
    .unwrap_err();
    assert_eq!(err_no_dir.code, "MISSING_WALLET_DIR");

    // 2. With durable 0700 --wallet-dir & --follow, recovered Alice in Ready persists WAL
    //    under <wallet_dir>/recovery_wals/, exits honestly on NeedsUser/Wait, and KEEPS WAL intact!
    let tmp = tempfile::tempdir().unwrap();
    let wdir = tmp.path().join("durable_recover_wallet");
    cfg.wallet_dir = Some(wdir.clone());

    let rep1 = run_seed_only_recovery_with_wallet(
        &cfg,
        &hex::encode(alice_root.as_bytes()),
        Some(rpc.clone()),
        Some(clock.clone()),
        Some(ok_wallet.clone()),
        Some(ok_wallet.clone()),
        false,
    )
    .unwrap();
    assert_eq!(rep1.found_count, 1);
    assert_eq!(rep1.failed_count, 0);
    assert!(!rep1.items[0].executed);
    let expected_wal = wdir
        .join("recovery_wals")
        .join(format!("{}.wal", addrs.state.to_base58()));
    assert_eq!(
        rep1.items[0].wal_path.as_deref(),
        Some(expected_wal.to_string_lossy().as_ref())
    );
    assert!(
        expected_wal.exists(),
        "non-terminal recovery WAL MUST be preserved inside <wallet_dir>/recovery_wals/"
    );
    let rec_dir_mode = fs::symlink_metadata(wdir.join("recovery_wals"))
        .unwrap()
        .mode()
        & 0o777;
    assert_eq!(rec_dir_mode, 0o700, "recovery_wals dir must be mode 0700");
    assert!(
        rep1.items[0].execution_note.contains("needs_user:")
            || rep1.items[0].execution_note.contains("wait"),
        "unexpected note: {}",
        rep1.items[0].execution_note
    );

    // 3. Second invocation seamlessly resumes the persisted WAL without deleting/clobbering it!
    let rep2 = run_seed_only_recovery_with_wallet(
        &cfg,
        &hex::encode(alice_root.as_bytes()),
        Some(rpc),
        Some(clock),
        Some(ok_wallet.clone()),
        Some(ok_wallet),
        false,
    )
    .unwrap();
    assert_eq!(rep2.found_count, 1);
    assert!(expected_wal.exists(), "WAL must remain intact after resume");
}

/// Injected monotonic clock that advances a fixed step on every read, so a
/// `claim_window + 60` s SDK timer elapses in milliseconds of real time.
struct SteppingClock {
    mono_ms: std::sync::atomic::AtomicU64,
    step_ms: u64,
    utc: i64,
    reads: AtomicUsize,
}

impl SteppingClock {
    fn new(utc: i64, step_ms: u64) -> Self {
        Self {
            mono_ms: std::sync::atomic::AtomicU64::new(50_000),
            step_ms,
            utc,
            reads: AtomicUsize::new(0),
        }
    }
}

impl HostClockCallback for SteppingClock {
    fn monotonic_ms(&self) -> CommonResult<u64> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.mono_ms.fetch_add(self.step_ms, Ordering::SeqCst))
    }
    fn device_utc(&self) -> CommonResult<i64> {
        Ok(self.utc)
    }
}

#[test]
fn r3_n_c1_follow_has_no_step_cap_and_ready_alice_refunds_after_fresh_timer() {
    let pool_id = Pubkey([0x11; 32]);
    let esc_id = Pubkey([0x22; 32]);
    let pool_elf = b"parnote-pool-r3-nc1";
    let esc_elf = b"parnote-escrow-r3-nc1";
    let fee_rec = Pubkey([0x33; 32]);

    let alice_root = WalletRoot::from_bytes([0x66; 64]);
    let bob_root = WalletRoot::from_bytes([0x76; 64]);
    let a_salt = [0xC3; 16];
    let b_salt = [0xD3; 16];
    let sc_a = SwapScalars::derive(
        SwapRole::Alice,
        &alice_root.swap_seed().0,
        &esc_id.0,
        &a_salt,
    )
    .unwrap();
    let sc_b =
        SwapScalars::derive(SwapRole::Bob, &bob_root.swap_seed().0, &esc_id.0, &b_salt).unwrap();

    let terms = SwapTerms {
        asset_chain_tag: AssetChainTag::new("zephyr:ZPH").unwrap(),
        alice_refund_auth: address(&alice_root.alice_refund_auth(0)),
        bob_claim_auth: address(&bob_root.bob_claim_auth(0)),
        S_a: sc_a.spend_pub(),
        S_b: sc_b.spend_pub(),
        U_a: sc_a.view_pub(),
        U_b: sc_b.view_pub(),
        alice_salt: a_salt,
        bob_salt: b_salt,
        zeph_height_hint: 500_000,
        payout_amount: LAMPORTS_PER_SOL,
        claim_stipend: 20_000_000,
        target_amount: 50_000_000_000_000,
        t0: 1_900_001_000,
        t_ready_deadline: 1_900_006_000,
        t2: 1_900_030_000,
        claim_window: 1_800,
        target_min_conf: 20,
        integrator_id: 0,
    };
    let addrs = terms.addresses(&esc_id);
    let df = deployer_fee(terms.payout_amount, 50).unwrap();
    let tcd = 1_900_005_000;
    let full_ready = encode_escrow_full_raw(
        &terms,
        &esc_id,
        df,
        Status::Ready,
        0x01,
        1_900_000_000,
        tcd,
        [0u8; 32],
    );

    // Unit check of the per-plan deadline (default 1,920 s; the refunding party's
    // default is capped at t2 - 900 - now but floored at 300 s; explicit values are
    // honored; recovered Bob plans are never capped; 0 = single step) (C-P2-01).
    let now_ts = tcd + 100;
    let decoded = EscrowState::decode(&full_ready).unwrap();
    assert_eq!(
        effective_follow_max_wait_secs(None, Some(&decoded), true, now_ts),
        1_920
    );
    assert_eq!(
        effective_follow_max_wait_secs(Some(0), Some(&decoded), true, now_ts),
        0
    );
    assert_eq!(
        effective_follow_max_wait_secs(Some(5_000), Some(&decoded), true, now_ts),
        5_000
    );
    let near_t2 = terms.t2 - 900 - 600;
    assert_eq!(
        effective_follow_max_wait_secs(Some(86_400), Some(&decoded), true, near_t2),
        86_400,
        "an explicit --max-wait-secs is never cut off at t2 - 900"
    );
    assert_eq!(
        effective_follow_max_wait_secs(None, Some(&decoded), true, near_t2),
        600
    );
    assert_eq!(
        effective_follow_max_wait_secs(None, Some(&decoded), false, near_t2),
        1_920,
        "recovered Bob plans are never capped at t2 - 900"
    );
    // Continuity across the cutoff: the capped default declines to the 300 s
    // floor and stays there (no jump when t2 - 900 - now reaches 0).
    let mut prev = u64::MAX;
    for offset in [700i64, 400, 301, 300, 299, 1, 0, -1, -10_000] {
        let v = effective_follow_max_wait_secs(None, Some(&decoded), true, terms.t2 - 900 - offset);
        assert!(
            v <= prev,
            "non-increasing toward the cutoff at offset {offset}"
        );
        assert!(v >= FOLLOW_DEFAULT_MAX_WAIT_SECS);
        prev = v;
    }
    assert_eq!(
        effective_follow_max_wait_secs(None, Some(&decoded), true, terms.t2 - 900 - 1),
        effective_follow_max_wait_secs(None, Some(&decoded), true, terms.t2 - 900 + 1),
    );
    assert_eq!(
        effective_follow_max_wait_secs(None, None, true, now_ts),
        FOLLOW_DEFAULT_MAX_WAIT_SECS
    );
    let open_state = EscrowState::decode(&encode_escrow_full_raw(
        &terms,
        &esc_id,
        df,
        Status::Open,
        0x00,
        1_900_000_000,
        0,
        [0u8; 32],
    ))
    .unwrap();
    assert_eq!(
        effective_follow_max_wait_secs(None, Some(&open_state), true, now_ts),
        FOLLOW_DEFAULT_MAX_WAIT_SECS
    );

    let mut accounts = BTreeMap::new();
    for (k, v) in make_program_accounts(pool_id, pool_elf) {
        accounts.insert(k, v);
    }
    for (k, v) in make_program_accounts(esc_id, esc_elf) {
        accounts.insert(k, v);
    }
    accounts.insert(addrs.state, (esc_id, full_ready));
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
    let ok_wallet = Arc::new(MockRecoveryWallet::new(false));
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = RecoveryConfig {
        cluster: RecoveryCluster::Devnet,
        rpc_urls: vec![
            "https://op1.example.com".into(),
            "https://op2.example.org".into(),
        ],
        second_target_daemon_url: None,
        unsafe_single_target_daemon: false,
        target_daemon_url: "http://127.0.0.1:17767".into(),
        target_wallet_rpc_url: Some("http://127.0.0.1:17768".into()),
        ephemeral_wallet_rpc_url: Some("http://127.0.0.1:17769".into()),
        wallet_dir: Some(tmp.path().join("short_deadline")),
        target_destination: "ZPH_DEST_ADDR".into(),
        settle_destination: None,
        gap_limit: 2,
        execute_settle: true,
        execute_sweep: false,
        follow: true,
        max_wait_secs: Some(1_000),
        follow_poll_ms: 1,
        confirm_timeout_secs: 2,
        confirm_poll_ms: 10,
        allow_private_urls: true,
        devnet_pins: Some(pins),
        guards: FundMoveGuards {
            yes: true,
            max_amount: Some(LAMPORTS_PER_SOL),
            expected_escrow_program: Some(esc_id.to_base58()),
            expected_deployer_fee_bps: Some(50),
        },
    };
    let alice_hex = hex::encode(alice_root.as_bytes());

    // 1. Negative control: a 1,000 s deadline is shorter than the fresh 1,860 s timer, so
    //    the loop times out honestly, broadcasts nothing and preserves the WAL.
    let short_rpc = Arc::new(MockRecoveryRpc::new(accounts.clone(), now_ts));
    let short_clock = Arc::new(SteppingClock::new(now_ts, 1_000));
    let short = run_seed_only_recovery_with_wallet(
        &cfg,
        &alice_hex,
        Some(short_rpc.clone()),
        Some(short_clock),
        Some(ok_wallet.clone()),
        Some(ok_wallet.clone()),
        false,
    )
    .unwrap();
    assert_eq!(short.found_count, 1);
    assert_eq!(short.failed_count, 0);
    assert!(!short.items[0].executed);
    assert!(
        short.items[0]
            .execution_note
            .starts_with("wait_timeout (1000s)"),
        "unexpected note: {}",
        short.items[0].execution_note
    );
    assert!(short_rpc.sent_txs.lock().unwrap().is_empty());
    assert!(
        std::path::Path::new(short.items[0].wal_path.as_deref().unwrap()).exists(),
        "non-terminal WAL must survive a --follow timeout"
    );

    // 2. Default deadline (None -> claim_window + 120 = 1,920 s): the fresh timer completes
    //    across far more than 64 Wait iterations and the recovered Alice broadcasts refund.
    cfg.wallet_dir = Some(tmp.path().join("default_deadline"));
    cfg.max_wait_secs = None;
    let rpc = Arc::new(MockRecoveryRpc::new(accounts, now_ts));
    let clock = Arc::new(SteppingClock::new(now_ts, 1_000));
    let rep = run_seed_only_recovery_with_wallet(
        &cfg,
        &alice_hex,
        Some(rpc.clone()),
        Some(clock.clone()),
        Some(ok_wallet.clone()),
        Some(ok_wallet),
        false,
    )
    .unwrap();
    assert_eq!(rep.found_count, 1);
    assert_eq!(rep.failed_count, 0, "note: {}", rep.items[0].execution_note);
    let steps = rep.items[0].follow_steps.unwrap();
    assert!(
        steps > 64,
        "the --follow loop must not stop at the old 64-step cap (steps = {steps})"
    );
    assert!(
        rep.items[0].executed,
        "recovered Ready Alice must refund once the fresh timer completes; note={}",
        rep.items[0].execution_note
    );
    assert!(!rep.items[0].tx_hashes.is_empty());
    let sent = rpc.sent_txs.lock().unwrap();
    assert!(!sent.is_empty(), "refund must be broadcast");
    let refund_tx = decode_transaction(&sent[0]).unwrap();
    assert!(
        refund_tx
            .instructions
            .iter()
            .any(
                |ix| refund_tx.static_keys[ix.program_id_index as usize] == esc_id
                    && ix.data.first() == Some(&0x03)
            ),
        "broadcast tx must contain refund (0x03)"
    );
    assert!(clock.reads.load(Ordering::SeqCst) as u64 * 1_000 >= 1_860_000);
}

/// Phase 3.5b audit R1 `P1-02`: `LiveRecoveryWallet2` never sends a lock, in
/// any asset; every lock-sending method refuses before any RPC.
#[test]
fn p35b_r1_live_recovery_wallet_refuses_every_lock_send() {
    let live_w = LiveRecoveryWallet2::new(
        "http://127.0.0.1:17767",
        Some("http://127.0.0.1:17768"),
        "http://127.0.0.1:17769",
    )
    .unwrap();
    let a = SwapScalars::derive(SwapRole::Alice, &[0x31; 32], &[0x22; 32], &[0x41; 16]).unwrap();
    let b = SwapScalars::derive(SwapRole::Bob, &[0x32; 32], &[0x22; 32], &[0x42; 16]).unwrap();
    let v = parnote_sdk_core::crypto::ed25519::view_key(
        &b.u,
        &a.view_pub(),
        &a.view_pub(),
        &b.view_pub(),
    )
    .unwrap();
    let s_sum =
        parnote_sdk_core::crypto::ed25519::split_sum(&a.spend_pub(), &b.spend_pub()).unwrap();
    let core_split = parnote_sdk_core::wallet::SplitAddress::for_prefix(0x12, s_sum, &v).unwrap();
    for asset in ["ZPH", "ZSD", "ZRS", "ZYS"] {
        let split = CommonSplitAddress::from_core(&core_split);
        let e =
            HostWalletCallback::send_to_split_address(&live_w, split.clone(), asset.into(), 7_000)
                .unwrap_err();
        assert!(matches!(e, CommonError::Refused { .. }), "{asset}: {e:?}");
        let e = HostWalletTwoPhaseCallback::build_split_lock(&live_w, split, asset.into(), 7_000)
            .unwrap_err();
        assert!(matches!(e, CommonError::Refused { .. }), "{asset}: {e:?}");
    }
    let e = HostWalletTwoPhaseCallback::relay_lock(
        &live_w,
        CommonBuiltLock {
            tx_hash: "aa".repeat(32),
            tx_metadata: vec![0xca, 0xfe],
            fee: 1,
        },
    )
    .unwrap_err();
    assert!(matches!(e, CommonError::Refused { .. }), "{e:?}");
}

/// Phase 3.5b audit R1 `P1-02`: when `parnote-recover` resumes an existing
/// WAL (here an intact, non-recovered Bob WAL), it durably adopts the
/// recovered-party rules under every build, `native` included.
#[test]
fn p35b_r1_recover_resume_always_adopts_recovered_rules() {
    use parnote_ffi_common::wal_storage::FfiWalStorage;
    use parnote_sdk_core::{
        escrow::{T0Profile, ix::EscrowDeployment},
        swap::{
            engine::{SessionParams, SwapSession},
            wal::Role,
        },
    };

    let pool_id = Pubkey([0x11; 32]);
    let esc_id = Pubkey([0x22; 32]);
    let pool_elf = b"parnote-pool-p35b-r1";
    let esc_elf = b"parnote-escrow-p35b-r1";
    let fee_rec = Pubkey([0x33; 32]);

    let alice_root = WalletRoot::from_bytes([0x67; 64]);
    let bob_root = WalletRoot::from_bytes([0x77; 64]);
    let a_salt = [0xC5; 16];
    let b_salt = [0xD5; 16];
    let sc_a = SwapScalars::derive(
        SwapRole::Alice,
        &alice_root.swap_seed().0,
        &esc_id.0,
        &a_salt,
    )
    .unwrap();
    let sc_b =
        SwapScalars::derive(SwapRole::Bob, &bob_root.swap_seed().0, &esc_id.0, &b_salt).unwrap();
    let terms = SwapTerms {
        asset_chain_tag: AssetChainTag::new("zephyr:ZSD").unwrap(),
        alice_refund_auth: address(&alice_root.alice_refund_auth(0)),
        bob_claim_auth: address(&bob_root.bob_claim_auth(0)),
        S_a: sc_a.spend_pub(),
        S_b: sc_b.spend_pub(),
        U_a: sc_a.view_pub(),
        U_b: sc_b.view_pub(),
        alice_salt: a_salt,
        bob_salt: b_salt,
        zeph_height_hint: 500_000,
        payout_amount: LAMPORTS_PER_SOL,
        claim_stipend: 20_000_000,
        target_amount: 50_000_000_000_000,
        t0: 1_900_001_000,
        t_ready_deadline: 1_900_006_000,
        t2: 1_900_030_000,
        claim_window: 3_600,
        target_min_conf: 20,
        integrator_id: 0,
    };
    let addrs = terms.addresses(&esc_id);
    let df = deployer_fee(terms.payout_amount, 50).unwrap();
    let full_ready = encode_escrow_full_raw(
        &terms,
        &esc_id,
        df,
        Status::Ready,
        0x01,
        1_900_000_000,
        1_900_005_000,
        [0u8; 32],
    );
    let mut accounts = BTreeMap::new();
    for (k, v) in make_program_accounts(pool_id, pool_elf) {
        accounts.insert(k, v);
    }
    for (k, v) in make_program_accounts(esc_id, esc_elf) {
        accounts.insert(k, v);
    }
    accounts.insert(addrs.state, (esc_id, full_ready));
    let now_ts = 1_900_002_000;
    let rpc = Arc::new(MockRecoveryRpc::new(accounts, now_ts));
    let clock = Arc::new(FixedClock::new(now_ts));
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

    // Seed an intact (non-recovered) Bob WAL at the recovery WAL path. A
    // `Ready` chain state never marks an intact Bob WAL recovered on its own
    // (Alice signs `set_ready` unilaterally), so only the resume rule can.
    let tmp = tempfile::tempdir().unwrap();
    let wdir = tmp.path().join("durable_recover_wallet");
    let rec_dir = wdir.join("recovery_wals");
    fs::create_dir_all(&rec_dir).unwrap();
    fs::set_permissions(&wdir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&rec_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let wal_p = rec_dir.join(format!("{}.wal", addrs.state.to_base58()));
    let head_p = rec_dir.join(format!("{}.head", addrs.state.to_base58()));
    let swap_id_hex = hex::encode(addrs.terms_hash);
    let params = SessionParams {
        deployment: EscrowDeployment {
            program_id: esc_id,
            deployer_fee_bps: 50,
            deployer_fee_recipient: fee_rec,
        },
        destination: "ZSD_DEST_ADDR".into(),
        settle_destination: address(&bob_root.bob_claim_auth(0)),
        t0_profile: T0Profile::Standard,
    };
    let open_storage = || {
        FfiWalStorage::open(
            Some(wal_p.to_str().unwrap()),
            Some(head_p.to_str().unwrap()),
            swap_id_hex.clone(),
            None,
        )
        .unwrap()
    };
    let mut rng = parnote_ffi_common::rt::OsRng;
    let intact = SwapSession::create(
        open_storage(),
        *bob_root.wal_key(),
        Role::Bob,
        terms.clone(),
        0,
        None,
        &bob_root.swap_seed(),
        &params,
        &mut rng,
    )
    .unwrap();
    assert!(!intact.is_recovered(), "the seeded WAL is intact");
    drop(intact);

    let ok_wallet = Arc::new(MockRecoveryWallet::new(false));
    let cfg = RecoveryConfig {
        cluster: RecoveryCluster::Devnet,
        rpc_urls: vec![
            "https://op1.example.com".into(),
            "https://op2.example.org".into(),
        ],
        second_target_daemon_url: None,
        unsafe_single_target_daemon: false,
        target_daemon_url: "http://127.0.0.1:17767".into(),
        target_wallet_rpc_url: Some("http://127.0.0.1:17768".into()),
        ephemeral_wallet_rpc_url: Some("http://127.0.0.1:17769".into()),
        wallet_dir: Some(wdir.clone()),
        target_destination: "ZSD_DEST_ADDR".into(),
        settle_destination: Some(address(&bob_root.bob_claim_auth(0)).to_base58()),
        gap_limit: 2,
        execute_settle: true,
        execute_sweep: false,
        follow: false,
        max_wait_secs: Some(1),
        follow_poll_ms: 25,
        confirm_timeout_secs: 2,
        confirm_poll_ms: 10,
        allow_private_urls: true,
        devnet_pins: Some(pins),
        guards: FundMoveGuards {
            yes: true,
            max_amount: Some(LAMPORTS_PER_SOL),
            expected_escrow_program: Some(esc_id.to_base58()),
            expected_deployer_fee_bps: Some(50),
        },
    };
    let rep = run_seed_only_recovery_with_wallet(
        &cfg,
        &hex::encode(bob_root.as_bytes()),
        Some(rpc),
        Some(clock),
        Some(ok_wallet.clone()),
        Some(ok_wallet),
        false,
    )
    .unwrap();
    assert_eq!(rep.found_count, 1);
    assert_eq!(
        rep.items[0].wal_path.as_deref(),
        Some(wal_p.to_string_lossy().as_ref()),
        "the existing WAL was resumed"
    );

    let resumed = SwapSession::resume(
        open_storage(),
        *bob_root.wal_key(),
        addrs.terms_hash,
        &bob_root.swap_seed(),
        &params,
        &mut rng,
    )
    .unwrap();
    assert!(
        resumed.is_recovered(),
        "parnote-recover durably adopted the recovered-party rules on WAL resume"
    );
}

#[test]
fn track2_t2_6_ssrf_quorum_and_second_daemon_guards() {
    use std::time::Duration;

    // 1. Fable S2 M-1: duplicate/same-host RPC URLs rejected immediately in confirm_signature_on_rpcs.
    let dup_err = confirm_signature_on_rpcs(
        &[
            "https://rpc.op-a.example/v1".into(),
            "https://rpc.op-a.example/v2".into(),
        ],
        None,
        "1111111111111111111111111111111111111111111111111111111111111111",
        Duration::from_millis(50),
        Duration::from_millis(10),
    )
    .expect_err("duplicate host RPC URLs must fail immediately");
    assert_eq!(dup_err.code, "DUPLICATE_RPC_OPERATORS");

    // 2. Carbon S2 H-03: direct loopback RPC rejected when allow_private_urls is false.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let _srv = std::thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut buf = [0u8; 512];
            let _ = std::io::Read::read(&mut s, &mut buf);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/evil\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = std::io::Write::write_all(&mut s, resp.as_bytes());
        }
    });
    let ssrf_err = confirm_signature_on_rpcs(
        &[format!("http://{addr}"), "https://198.51.100.2:8899".into()],
        None,
        "1111111111111111111111111111111111111111111111111111111111111111",
        Duration::from_millis(200),
        Duration::from_millis(50),
    );
    assert!(ssrf_err.is_err(), "loopback/redirect must never confirm");

    // 3. Carbon S2 M-03: --execute-sweep against live wallet without --second-target-daemon
    //    must fail closed unless --unsafe-single-target-daemon is explicitly set.
    let err_daemon = LiveRecoveryWallet2::new_with_options(
        "http://127.0.0.1:17767",
        Some("http://127.0.0.1:17767"),
        None,
        "http://127.0.0.1:18082",
        true,
    )
    .err()
    .expect("duplicate primary/secondary target daemon must be rejected");
    assert_eq!(err_daemon.code, "DUPLICATE_TARGET_DAEMON");
}
