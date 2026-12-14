// SPDX-License-Identifier: AGPL-3.0-or-later
//! High-level CLI workflows wrapping `parnote-sdk-core` and `parnote-ffi-common`:
//! - Wallet init & address inspection (with `<wallet_dir>/burned_keys.json` enforcement)
//! - Shielded SOL pool actions (fail-closed until live RPC/pins/prover wiring)
//! - SOL <-> ZPH swaps (public & shielded) with upfront `DEPLOYER_FEE_BPS` display,
//!   total lock outflow guard accounting, real `OracleMemo::validate_against_terms`
//!   cross-check, and bilateral `ADR-005` `spl-memo` v2 default-ON / `--no-oracle-memo`
//! - `close_settled_state` (`0x08`) rent-reclaim transaction builder (refusing zero blockhash)
//! - Origin Receipt static decode & inspect
//! - Separate open-bounty (`bind = 0`) vs sponsored atomic bundle (`bind = 1`) examples

use std::{
    fs,
    io::{BufRead, Write},
    path::Path,
};

use parnote_sdk_core::{
    consts::{FLAG_BIND_FEE_RECIPIENT, FLAG_HAS_ADAPTER_DATA_HASH},
    escrow::{
        AssetChainTag, SwapTerms, deployer_fee,
        ix::{self as eix, EscrowDeployment},
    },
    keys::{WalletRoot, address, generate_mnemonic},
    note::{
        address::ShieldedAddress, burned::BurnedKeys, encryption::view_public, owner_pk,
        receipt::OriginReceipt,
    },
    pool::{PoolAccounts, TransactArgs},
    solana::{
        compute_budget::with_budget_explicit_price,
        message::Message,
        pubkey::{Pubkey, well_known},
    },
    swap::oracle_memo::{OracleMemo, asset_memo_info},
};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    adr004::parse_wallet_root_secret,
    hygiene::write_secret_file_exclusive,
    output::{CliError, CliResult, FundMoveActual, FundMoveGuards, check_secret_reveal},
};

/// Default claim stipend lamports used for swap previews when not overridden.
pub const DEFAULT_PREVIEW_CLAIM_STIPEND_LAMPORTS: u64 = 5_000_000;

/// Loads `<wallet_dir>/burned_keys.json` if present (`C-08`), failing closed on
/// corrupt or unreadable files so a burned Origin Receipt key index can NEVER
/// be silently re-issued.
pub fn load_burned_keys_for_wallet_dir(wallet_dir: Option<&Path>) -> CliResult<BurnedKeys> {
    let Some(dir) = wallet_dir else {
        return Ok(BurnedKeys::new());
    };
    let path = dir.join("burned_keys.json");
    if !path.exists() {
        return Ok(BurnedKeys::new());
    }
    let raw = fs::read(&path).map_err(|e| {
        CliError::safety_veto(
            "BURNED_KEYS_READ_FAILED",
            format!("failed reading {}: {e}", path.display()),
        )
    })?;
    BurnedKeys::from_bytes(&raw).map_err(|e| {
        CliError::safety_veto(
            "BURNED_KEYS_CORRUPT",
            format!("failed decoding {}: {e}", path.display()),
        )
    })
}

fn derive_shielded_address_str(
    root: &WalletRoot,
    key_index: u32,
    view_account: u32,
    burned: &BurnedKeys,
) -> CliResult<String> {
    let sk = root
        .pool_sk(key_index)
        .map_err(|e| CliError::safety_veto("SHIELDED_ADDR_FAILED", e.to_string()))?;
    let pk =
        owner_pk(&sk).map_err(|e| CliError::safety_veto("SHIELDED_ADDR_FAILED", e.to_string()))?;
    let view_sec = root.note_view_secret_for(view_account);
    let view_pub = view_public(&view_sec);
    let addr = ShieldedAddress::issue(pk, key_index, view_pub, burned)
        .map_err(|e| CliError::safety_veto("BURNED_KEY_INDEX_REJECTED", e.to_string()))?;
    Ok(addr.encode())
}

/// Wallet initialization command (`C-07`).
///
/// Refuses to generate and silently discard a mnemonic if neither
/// `--out-secret-file`, non-TTY `--reveal-secret`, nor interactive TTY display
/// with word-check confirmation is available.
pub fn run_wallet_init(
    out_secret_file: Option<&Path>,
    reveal_secret: bool,
    stdout_is_tty: bool,
) -> CliResult<Value> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut stderr = std::io::stderr();
    run_wallet_init_with_io(
        out_secret_file,
        reveal_secret,
        stdout_is_tty,
        &mut reader,
        &mut stderr,
    )
}

/// Testable implementation of `wallet init` accepting custom interactive I/O.
pub fn run_wallet_init_with_io<R: BufRead, W: Write>(
    out_secret_file: Option<&Path>,
    reveal_secret: bool,
    stdout_is_tty: bool,
    reader: &mut R,
    prompt_out: &mut W,
) -> CliResult<Value> {
    let reveal = check_secret_reveal(reveal_secret, stdout_is_tty)?;
    // C-07: Never generate a mnemonic with zero secret sink!
    if out_secret_file.is_none() && !reveal && !stdout_is_tty {
        return Err(CliError::usage(
            "NO_SECRET_SINK",
            "wallet init requires --out-secret-file <PATH>, non-TTY --reveal-secret, or an interactive TTY for mnemonic backup confirmation",
        ));
    }

    let mut rng = OsRng;
    let mnemonic = generate_mnemonic(&mut rng);
    if let Some(path) = out_secret_file {
        let mut line = Zeroizing::new(mnemonic.as_bytes().to_vec());
        line.push(b'\n');
        write_secret_file_exclusive(path, &line)?;
    } else if !reveal && stdout_is_tty {
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        if words.len() != 24 {
            return Err(CliError::safety_veto(
                "WALLET_INIT_FAILED",
                "generated mnemonic does not contain 24 words",
            ));
        }
        let _ = writeln!(
            prompt_out,
            "BACKUP THIS 24-WORD MNEMONIC OFFLINE (never shown again):\n{}\n",
            mnemonic.as_str()
        );
        let _ = write!(prompt_out, "Confirm backup by typing word #1: ");
        let _ = prompt_out.flush();
        let mut w1 = Zeroizing::new(String::new());
        reader
            .read_line(&mut w1)
            .map_err(|e| CliError::safety_veto("CONFIRM_READ_ERROR", e.to_string()))?;
        if w1.trim() != words[0] {
            return Err(CliError::confirmation_required(
                "MNEMONIC_BACKUP_NOT_CONFIRMED",
                "word #1 confirmation did not match generated mnemonic",
            ));
        }
        let _ = write!(prompt_out, "Confirm backup by typing word #24: ");
        let _ = prompt_out.flush();
        let mut w24 = Zeroizing::new(String::new());
        reader
            .read_line(&mut w24)
            .map_err(|e| CliError::safety_veto("CONFIRM_READ_ERROR", e.to_string()))?;
        if w24.trim() != words[23] {
            return Err(CliError::confirmation_required(
                "MNEMONIC_BACKUP_NOT_CONFIRMED",
                "word #24 confirmation did not match generated mnemonic",
            ));
        }
    }

    let root = WalletRoot::from_mnemonic(&mnemonic, "")
        .map_err(|e| CliError::safety_veto("WALLET_INIT_FAILED", e.to_string()))?;
    let sol_addr = address(&root.solana_main_account()).to_base58();
    let burned = BurnedKeys::new();
    let shielded_addr = derive_shielded_address_str(&root, 0, 0, &burned)?;
    let mut out = json!({
        "solana_main_account": sol_addr,
        "shielded_address": shielded_addr,
        "maker_announcement_key": address(&root.maker_key()).to_base58(),
        "saved_secret_file": out_secret_file.map(|p| p.display().to_string()),
        "secret_revealed": reveal,
        "interactive_backup_confirmed": out_secret_file.is_none() && !reveal && stdout_is_tty,
    });
    if reveal {
        out["mnemonic"] = json!(mnemonic.as_str());
    }
    Ok(out)
}

/// Wallet address inspection command (zero secrets emitted). Loads
/// `<wallet_dir>/burned_keys.json` when `wallet_dir` is provided (`C-08`) so
/// burned Origin Receipt indices are strictly rejected.
pub fn run_wallet_address(
    wallet_secret: &str,
    key_index: u32,
    view_account: u32,
    wallet_dir: Option<&Path>,
) -> CliResult<Value> {
    let root = parse_wallet_root_secret(wallet_secret)?;
    let burned = load_burned_keys_for_wallet_dir(wallet_dir)?;
    let shielded = derive_shielded_address_str(&root, key_index, view_account, &burned)?;
    Ok(json!({
        "solana_main_account": address(&root.solana_main_account()).to_base58(),
        "alice_swap_auth": address(&root.alice_refund_auth(key_index)).to_base58(),
        "bob_swap_auth": address(&root.bob_claim_auth(key_index)).to_base58(),
        "maker_announcement_key": address(&root.maker_key()).to_base58(),
        "shielded_address": shielded,
        "key_index": key_index,
        "view_account": view_account,
    }))
}

/// Upfront swap plan shown to the user before signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapPreview {
    pub direction: String,
    pub asset_chain_tag: String,
    pub opening: String,
    pub escrow_program_id: String,
    pub deployer_fee_bps: u16,
    pub deployer_fee_lamports: u64,
    pub claim_stipend_lamports: u64,
    pub total_sol_outflow_lamports: u64,
    pub payout_lamports: u64,
    pub target_amount_atomic: u64,
    pub user_oracle_memo_opt_in: bool,
    pub maker_oracle_memo_opt_in: bool,
    pub maker_opt_in_source: String,
    pub negotiated_oracle_memo_enabled: bool,
    pub oracle_memo_text: Option<String>,
    pub realized_price_e8: Option<u64>,
}

/// Builds an upfront swap preview displaying `DEPLOYER_FEE_BPS`, fee lamports,
/// total lock outflow (`payout + deployer_fee + claim_stipend`), opening kind,
/// and bilateral `ADR-005` `spl-memo` v2 status validated against real
/// `SwapTerms` via `OracleMemo::validate_against_terms` (`C-06`, `C-11`).
#[allow(clippy::too_many_arguments)]
pub fn build_swap_preview(
    direction: &str,
    asset_chain_tag: &str,
    shielded_opening: bool,
    escrow_program_b58: &str,
    deployer_fee_bps: u16,
    payout_lamports: u64,
    claim_stipend_lamports: u64,
    target_amount_atomic: u64,
    state_pda_b58: &str,
    bid_e8: u64,
    ask_e8: u64,
    no_oracle_memo: bool,
    maker_oracle_memo_opt_in: bool,
    guards: &FundMoveGuards,
    stdin_is_tty: bool,
) -> CliResult<SwapPreview> {
    if direction != "sol_to_zph" && direction != "zph_to_sol" {
        return Err(CliError::usage(
            "INVALID_DIRECTION",
            "direction must be sol_to_zph or zph_to_sol",
        ));
    }
    if payout_lamports == 0 || target_amount_atomic == 0 {
        return Err(CliError::usage(
            "ZERO_AMOUNT",
            "payout_lamports and target_amount_atomic must be > 0",
        ));
    }
    let _escrow_pk = Pubkey::from_base58(escrow_program_b58)
        .map_err(|e| CliError::usage("INVALID_ESCROW_PROGRAM", format!("bad pubkey: {e}")))?;
    let state_pda = Pubkey::from_base58(state_pda_b58)
        .map_err(|e| CliError::usage("INVALID_STATE_PDA", format!("bad state PDA: {e}")))?;
    let tag = AssetChainTag::new(asset_chain_tag)
        .map_err(|e| CliError::usage("INVALID_ASSET_TAG", e.to_string()))?;
    let (memo_asset, _decimals) = asset_memo_info(asset_chain_tag)
        .map_err(|e| CliError::usage("UNSUPPORTED_ASSET_TAG", e.to_string()))?;
    let fee_lamports = deployer_fee(payout_lamports, deployer_fee_bps)
        .map_err(|e| CliError::safety_veto("FEE_OVERFLOW", e.to_string()))?;

    // C-06: Total SOL lock outflow includes payout + deployer_fee + claim_stipend.
    let total_sol_outflow_lamports = if direction == "sol_to_zph" {
        payout_lamports
            .checked_add(fee_lamports)
            .and_then(|v| v.checked_add(claim_stipend_lamports))
            .ok_or_else(|| {
                CliError::safety_veto("OUTFLOW_OVERFLOW", "total SOL outflow overflow")
            })?
    } else {
        payout_lamports
    };

    guards.enforce(
        &FundMoveActual {
            amount_lamports: total_sol_outflow_lamports,
            escrow_program: escrow_program_b58.to_string(),
            deployer_fee_bps,
        },
        stdin_is_tty,
    )?;

    // Build canonical SwapTerms for OracleMemo::validate_against_terms (`C-11`).
    let preview_terms = SwapTerms {
        asset_chain_tag: tag,
        alice_refund_auth: Pubkey([0xA1; 32]),
        bob_claim_auth: Pubkey([0xB2; 32]),
        S_a: [0x11; 32],
        S_b: [0x22; 32],
        U_a: [0x33; 32],
        U_b: [0x44; 32],
        alice_salt: [0x55; 16],
        bob_salt: [0x66; 16],
        zeph_height_hint: 1,
        payout_amount: payout_lamports,
        claim_stipend: claim_stipend_lamports,
        target_amount: target_amount_atomic,
        t0: 1_900_001_000,
        t_ready_deadline: 1_900_006_000,
        t2: 1_900_030_000,
        claim_window: 3_600,
        target_min_conf: 20,
        integrator_id: 0,
    };

    let user_opt_in = !no_oracle_memo;
    let negotiated = user_opt_in && maker_oracle_memo_opt_in;
    let (memo_text, realized_price_e8) = if negotiated {
        let memo = OracleMemo::new(memo_asset, state_pda, bid_e8, ask_e8)
            .map_err(|e| CliError::safety_veto("INVALID_ORACLE_MEMO", e.to_string()))?;
        let realized = memo
            .validate_against_terms(&preview_terms, &state_pda, deployer_fee_bps)
            .map_err(|e| CliError::safety_veto("ORACLE_MEMO_TERMS_MISMATCH", e.to_string()))?;
        (Some(memo.encode()), Some(realized))
    } else {
        (None, None)
    };

    Ok(SwapPreview {
        direction: direction.to_string(),
        asset_chain_tag: asset_chain_tag.to_string(),
        opening: if shielded_opening {
            "shielded_create_swap_and_fund_from_pool".to_string()
        } else {
            "open_swap_public".to_string()
        },
        escrow_program_id: escrow_program_b58.to_string(),
        deployer_fee_bps,
        deployer_fee_lamports: fee_lamports,
        claim_stipend_lamports,
        total_sol_outflow_lamports,
        payout_lamports,
        target_amount_atomic,
        user_oracle_memo_opt_in: user_opt_in,
        maker_oracle_memo_opt_in,
        maker_opt_in_source: "simulated_local_flag".to_string(),
        negotiated_oracle_memo_enabled: negotiated,
        oracle_memo_text: memo_text,
        realized_price_e8,
    })
}

/// Validates safety guards for a shielded SOL pool operation (`deposit`,
/// `transfer`, or `withdraw`) and fails closed (`C-12`) because live Groth16
/// proving and broadcast require live RPC quorum, verified deployment pins,
/// and prover artifacts rather than emitting an exit-0 stub plan.
pub fn plan_pool_action(
    action: &str,
    amount_lamports: u64,
    escrow_program_b58: &str,
    deployer_fee_bps: u16,
    _recipient: Option<&str>,
    guards: &FundMoveGuards,
    stdin_is_tty: bool,
) -> CliResult<Value> {
    if !matches!(action, "deposit" | "transfer" | "withdraw") {
        return Err(CliError::usage(
            "INVALID_POOL_ACTION",
            "pool action must be deposit, transfer, or withdraw",
        ));
    }
    if amount_lamports == 0 {
        return Err(CliError::usage(
            "ZERO_AMOUNT",
            "amount_lamports must be greater than zero",
        ));
    }
    let _ = Pubkey::from_base58(escrow_program_b58)
        .map_err(|e| CliError::usage("INVALID_ESCROW_PROGRAM", e.to_string()))?;
    guards.enforce(
        &FundMoveActual {
            amount_lamports,
            escrow_program: escrow_program_b58.to_string(),
            deployer_fee_bps,
        },
        stdin_is_tty,
    )?;
    // C-12: NEVER emit exit 0 `"plan_verified_ready_to_sign"` without real RPC + prover wiring.
    Err(CliError::usage(
        "NOT_IMPLEMENTED",
        format!(
            "live shielded pool '{action}' execution requires live RPC quorum, verified program pins, and witnesscalc/prover artifacts; refusing stub exit-0 response"
        ),
    ))
}

/// Builds a `close_settled_state` (`0x08`) rent-reclaim transaction message
/// (never attaches an SPL Memo v2 instruction; enforces `--yes` guards;
/// strictly refuses an all-zero blockhash per `C-12`).
#[allow(clippy::too_many_arguments)]
pub fn build_close_settled_state_tx(
    escrow_program_b58: &str,
    deployer_fee_bps: u16,
    fee_recipient_b58: &str,
    state_pda_b58: &str,
    alice_refund_auth_b58: &str,
    bob_claim_auth_b58: &str,
    payer_b58: &str,
    cosigned: bool,
    recent_blockhash: [u8; 32],
    guards: &FundMoveGuards,
    stdin_is_tty: bool,
) -> CliResult<Value> {
    if recent_blockhash == [0u8; 32] {
        return Err(CliError::usage(
            "ZERO_BLOCKHASH_FORBIDDEN",
            "close_settled_state requires a real non-zero --recent-blockhash (all-zero blockhash refused)",
        ));
    }
    guards.enforce(
        &FundMoveActual {
            amount_lamports: 0,
            escrow_program: escrow_program_b58.to_string(),
            deployer_fee_bps,
        },
        stdin_is_tty,
    )?;
    let esc_pk = Pubkey::from_base58(escrow_program_b58)
        .map_err(|e| CliError::usage("INVALID_ESCROW_PROGRAM", e.to_string()))?;
    let fee_rec = if deployer_fee_bps == 0 {
        well_known::SYSTEM_PROGRAM
    } else {
        Pubkey::from_base58(fee_recipient_b58)
            .map_err(|e| CliError::usage("INVALID_FEE_RECIPIENT", e.to_string()))?
    };
    let state_pda = Pubkey::from_base58(state_pda_b58)
        .map_err(|e| CliError::usage("INVALID_STATE_PDA", e.to_string()))?;
    let alice_auth = Pubkey::from_base58(alice_refund_auth_b58)
        .map_err(|e| CliError::usage("INVALID_ALICE_AUTH", e.to_string()))?;
    let bob_auth = Pubkey::from_base58(bob_claim_auth_b58)
        .map_err(|e| CliError::usage("INVALID_BOB_AUTH", e.to_string()))?;
    let payer = Pubkey::from_base58(payer_b58)
        .map_err(|e| CliError::usage("INVALID_PAYER", e.to_string()))?;

    let dep = EscrowDeployment::new(esc_pk, deployer_fee_bps, fee_rec)
        .map_err(|e| CliError::safety_veto("INVALID_DEPLOYMENT", e.to_string()))?;
    let ix = eix::close_settled_state(&dep, &state_pda, &alice_auth, &bob_auth, cosigned);
    let msg = Message::compile_v0(
        &payer,
        &with_budget_explicit_price(&[ix], 35_000, 100),
        &[],
        recent_blockhash,
    )
    .map_err(|e| CliError::safety_veto("MSG_COMPILE_FAILED", e.to_string()))?;
    let msg_bytes = msg.serialize();
    Ok(json!({
        "instruction": "close_settled_state",
        "opcode_hex": "0x08",
        "state_pda": state_pda_b58,
        "cosigned": cosigned,
        "oracle_memo_attached": false,
        "recent_blockhash": bs58::encode(recent_blockhash).into_string(),
        "message_hex": hex::encode(&msg_bytes),
        "message_len": msg_bytes.len(),
    }))
}

/// Decodes and statically inspects a serialized Origin Receipt v1 hex payload.
pub fn inspect_origin_receipt_hex(receipt_hex: &str) -> CliResult<Value> {
    let bytes = hex::decode(receipt_hex.trim())
        .map_err(|e| CliError::usage("INVALID_RECEIPT_HEX", format!("bad receipt hex: {e}")))?;
    let rcpt = OriginReceipt::decode(&bytes)
        .map_err(|e| CliError::safety_veto("INVALID_ORIGIN_RECEIPT", e.to_string()))?;
    Ok(json!({
        "format": "PNRCPT01",
        "pool_program": rcpt.pool_program.to_base58(),
        "target_signature_hex": hex::encode(rcpt.target),
        "target_event": rcpt.target_event,
        "disclosed_notes_count": rcpt.notes.len(),
        "disclosed_dummies_count": rcpt.dummies.len(),
        "has_attestation": rcpt.attestation.is_some(),
        "binding_sha256_hex": hex::encode(rcpt.binding()),
    }))
}

/// Relay mode differentiating open-bounty (`bind = 0`) from sponsored atomic
/// bundle (`bind = 1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayExampleMode {
    OpenBountyBind0,
    SponsoredBundleBind1,
}

/// Produces a concrete, wire-valid `fund_swap_from_pool` instruction example
/// for either open-bounty (`bind = 0`) or sponsored atomic bundle (`bind = 1`).
#[allow(clippy::too_many_arguments)]
pub fn build_relay_example(
    mode: RelayExampleMode,
    pool_program_b58: &str,
    escrow_program_b58: &str,
    deployer_fee_bps: u16,
    fee_recipient_b58: &str,
    sponsor_or_relayer_b58: &str,
    payout_lamports: u64,
    relayer_fee_lamports: u64,
) -> CliResult<Value> {
    let pool_pk = Pubkey::from_base58(pool_program_b58)
        .map_err(|e| CliError::usage("INVALID_POOL_PROGRAM", e.to_string()))?;
    let esc_pk = Pubkey::from_base58(escrow_program_b58)
        .map_err(|e| CliError::usage("INVALID_ESCROW_PROGRAM", e.to_string()))?;
    let fee_rec = if deployer_fee_bps == 0 {
        well_known::SYSTEM_PROGRAM
    } else {
        Pubkey::from_base58(fee_recipient_b58)
            .map_err(|e| CliError::usage("INVALID_FEE_RECIPIENT", e.to_string()))?
    };
    let relayer = Pubkey::from_base58(sponsor_or_relayer_b58)
        .map_err(|e| CliError::usage("INVALID_RELAYER", e.to_string()))?;

    let dep = EscrowDeployment::new(esc_pk, deployer_fee_bps, fee_rec)
        .map_err(|e| CliError::safety_veto("INVALID_DEPLOYMENT", e.to_string()))?;
    let df = deployer_fee(payout_lamports, deployer_fee_bps)
        .map_err(|e| CliError::safety_veto("FEE_OVERFLOW", e.to_string()))?;
    let stipend = 20_000_000u64;
    let terms = SwapTerms {
        asset_chain_tag: AssetChainTag::new("zephyr:ZPH")
            .map_err(|e| CliError::safety_veto("ASSET_TAG_ERR", e.to_string()))?,
        alice_refund_auth: Pubkey([0xA1; 32]),
        bob_claim_auth: Pubkey([0xB2; 32]),
        S_a: [0x11; 32],
        S_b: [0x22; 32],
        U_a: [0x33; 32],
        U_b: [0x44; 32],
        alice_salt: [0x55; 16],
        bob_salt: [0x66; 16],
        zeph_height_hint: 500_000,
        payout_amount: payout_lamports,
        claim_stipend: stipend,
        target_amount: 100_000_000_000_000,
        t0: 1_900_001_000,
        t_ready_deadline: 1_900_006_000,
        t2: 1_900_030_000,
        claim_window: 3_600,
        target_min_conf: 20,
        integrator_id: 0,
    };
    let addrs = terms.addresses(&esc_pk);
    let bind_flag = match mode {
        RelayExampleMode::OpenBountyBind0 => 0u8,
        RelayExampleMode::SponsoredBundleBind1 => FLAG_BIND_FEE_RECIPIENT,
    };
    let flags = FLAG_HAS_ADAPTER_DATA_HASH | bind_flag;
    let args = TransactArgs {
        proof: [1u8; 128],
        root: [0x01; 32],
        nf_0: [0x02; 32],
        nf_1: [0x03; 32],
        cm_0: [0x04; 32],
        cm_1: [0x05; 32],
        public_in: 0,
        public_out: payout_lamports.saturating_add(df).saturating_add(stipend),
        fee: relayer_fee_lamports,
        flags,
        root_index: 0,
        ct_0: [0u8; 89],
        ct_1: [0u8; 89],
        adapter_data_hash: Some(addrs.terms_hash),
    };
    let pool_accounts = PoolAccounts::new(pool_pk, Pubkey([0x12; 32]));
    let fund_ix = eix::fund_swap_from_pool(&dep, &pool_accounts, &relayer, &addrs, &args, &relayer)
        .map_err(|e| CliError::safety_veto("FUND_IX_ERROR", e.to_string()))?;

    let (mode_str, bind_bit, bundle_tx_count, note) = match mode {
        RelayExampleMode::OpenBountyBind0 => (
            "open_bounty_relay",
            0u8,
            1u8,
            "Open-bounty fund_swap_from_pool relay (bind = 0): any relayer may submit and collect the pool fee after Alice has already created the Unfunded escrow.",
        ),
        RelayExampleMode::SponsoredBundleBind1 => (
            "sponsored_atomic_bundle",
            1u8,
            3u8,
            "Sponsored atomic bundle (bind = 1): CreateSwap + FundSwapFromPool (+ separate Jito tip tx) submitted atomically; FLAG_BIND_FEE_RECIPIENT binds the fee recipient to the sponsor inside ext_hash.",
        ),
    };

    Ok(json!({
        "mode": mode_str,
        "bind_fee_recipient": bind_bit,
        "proof_flags_hex": format!("0x{:02x}", flags),
        "wire_caller_flags_hex": format!("0x{:02x}", flags & !FLAG_HAS_ADAPTER_DATA_HASH),
        "bundle_tx_count": bundle_tx_count,
        "state_pda": addrs.state.to_base58(),
        "vault_pda": addrs.vault.to_base58(),
        "terms_hash_hex": hex::encode(addrs.terms_hash),
        "fund_ix_program_id": fund_ix.program_id.to_base58(),
        "fund_ix_opcode_hex": format!("0x{:02x}", fund_ix.data[0]),
        "fund_ix_data_len": fund_ix.data.len(),
        "note": note,
    }))
}
