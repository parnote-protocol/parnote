// SPDX-License-Identifier: AGPL-3.0-or-later
//! ADR-004 cross-chain wallet derivation commands:
//! - `derive-from-external --chain <ZPH|XMR|BTC>`
//! - `derive-target-seed --chain <ZPH|XMR|BTC> [--cryptonote-spend-key]`
//!
//! Strictly enforces normalized chain tags (`"ZPH"`, `"XMR"`, `"BTC"`, NEVER
//! `"zephyr:ZPH"`), canonical `< L` scalars for CryptoNote chains, spend-authority
//! warnings, and `--reveal-secret` redaction rules.

use parnote_sdk_core::keys::{WalletRoot, address, derive_bip39_mnemonic_from_external};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::output::{CliError, CliResult, check_secret_reveal};

/// Explicit spend-authority warning printed whenever deriving a target-chain
/// seed or CryptoNote spend key from a Parnote root.
pub const SPEND_AUTHORITY_WARNING: &str = "WARNING: The derived key grants FULL SPEND AUTHORITY on the target chain. Anyone with this key or your Parnote mnemonic can spend funds on that chain. Never share it or paste it into untrusted software.";

/// Validates normalized ADR-004 chain tag (`ZPH`, `XMR`, `BTC`, etc.) and
/// explicitly rejects wire asset tags like `zephyr:ZPH`.
pub fn validate_adr004_chain_tag(chain: &str) -> CliResult<()> {
    if chain.contains(':') {
        return Err(CliError::safety_veto(
            "INVALID_ADR004_CHAIN_TAG",
            format!(
                "chain tag '{chain}' is a wire asset identifier; ADR-004 requires a normalized chain tag such as ZPH, XMR, or BTC (never zephyr:ZPH)"
            ),
        ));
    }
    if chain.is_empty()
        || chain.len() > 16
        || !chain
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err(CliError::safety_veto(
            "INVALID_ADR004_CHAIN_TAG",
            format!("chain tag '{chain}' must be 1..=16 uppercase ASCII A-Z or 0-9 characters"),
        ));
    }
    Ok(())
}

/// Parses a 64-hex-char (32-byte) external secret into a zeroizing buffer.
pub fn parse_external_secret_hex(hex_str: &str) -> CliResult<Zeroizing<[u8; 32]>> {
    let clean = hex_str.trim().strip_prefix("0x").unwrap_or(hex_str.trim());
    let decoded = Zeroizing::new(hex::decode(clean).map_err(|e| {
        CliError::usage(
            "INVALID_EXTERNAL_SECRET_HEX",
            format!("external secret must be 64 hex characters (32 bytes): {e}"),
        )
    })?);
    if decoded.len() != 32 {
        return Err(CliError::usage(
            "INVALID_EXTERNAL_SECRET_LEN",
            format!("external secret must be 32 bytes, got {}", decoded.len()),
        ));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&decoded);
    Ok(arr)
}

/// Parses either a 24-word BIP-39 English mnemonic or a 128-hex-char (64-byte)
/// raw wallet root into a [`WalletRoot`].
pub fn parse_wallet_root_secret(secret: &str) -> CliResult<WalletRoot> {
    let trimmed = secret.trim();
    if trimmed.split_whitespace().count() == 24 {
        return WalletRoot::from_mnemonic(trimmed, "").map_err(|e| {
            CliError::usage("INVALID_MNEMONIC", format!("invalid 24-word mnemonic: {e}"))
        });
    }
    let clean = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if clean.len() == 128 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes =
            Zeroizing::new(hex::decode(clean).map_err(|e| {
                CliError::usage("INVALID_ROOT_HEX", format!("root hex error: {e}"))
            })?);
        let mut arr = Zeroizing::new([0u8; 64]);
        arr.copy_from_slice(&bytes);
        return Ok(WalletRoot::from_bytes(*arr));
    }
    Err(CliError::usage(
        "INVALID_WALLET_SECRET",
        "wallet secret must be a 24-word English BIP-39 mnemonic or 64-byte (128 hex) root",
    ))
}

/// Executes `parnote-cli derive-from-external --chain <CHAIN>`.
pub fn run_derive_from_external(
    chain: &str,
    external_secret_hex: &str,
    reveal_secret: bool,
    stdout_is_tty: bool,
) -> CliResult<Value> {
    validate_adr004_chain_tag(chain)?;
    let reveal = check_secret_reveal(reveal_secret, stdout_is_tty)?;
    let ext_bytes = parse_external_secret_hex(external_secret_hex)?;
    let mnemonic = derive_bip39_mnemonic_from_external(chain, &ext_bytes).map_err(|e| {
        CliError::safety_veto("ADR004_DERIVE_REFUSED", format!("ADR-004 refusal: {e}"))
    })?;
    let root = WalletRoot::from_mnemonic(&mnemonic, "").map_err(|e| {
        CliError::safety_veto("ADR004_ROOT_ERROR", format!("root derivation error: {e}"))
    })?;
    let sol_addr = address(&root.solana_main_account()).to_base58();
    let maker_key = address(&root.maker_key()).to_base58();

    let mut payload = json!({
        "chain": chain,
        "derivation_domain": "parnote-bip39-from-external-v1",
        "solana_main_account": sol_addr,
        "solana_path": "m/44'/501'/0'/0'",
        "maker_announcement_key": maker_key,
        "secret_revealed": reveal,
    });
    if reveal {
        payload["mnemonic"] = json!(mnemonic.as_str());
    }
    Ok(payload)
}

/// Returns `true` for CryptoNote chains (`ZPH`, `XMR`) that automatically use
/// canonical Ed25519 `sc_reduce` spend-key derivation (`C-10`).
pub fn is_cryptonote_chain(chain: &str) -> bool {
    matches!(chain, "ZPH" | "XMR")
}

/// Executes `parnote-cli derive-target-seed --chain <CHAIN>`.
/// Automatically derives the canonical CryptoNote `sc_reduce` spend scalar for
/// `ZPH` and `XMR` (`C-10`).
pub fn run_derive_target_seed(
    chain: &str,
    wallet_secret: &str,
    cryptonote_spend_key: bool,
    reveal_secret: bool,
    stdout_is_tty: bool,
) -> CliResult<Value> {
    validate_adr004_chain_tag(chain)?;
    let reveal = check_secret_reveal(reveal_secret, stdout_is_tty)?;
    let root = parse_wallet_root_secret(wallet_secret)?;
    let use_cryptonote = cryptonote_spend_key || is_cryptonote_chain(chain);
    let derived = if use_cryptonote {
        root.derive_cryptonote_spend_key(chain)
    } else {
        root.derive_target_wallet_seed(chain)
    }
    .map_err(|e| {
        CliError::safety_veto(
            "ADR004_TARGET_SEED_REFUSED",
            format!("ADR-004 refusal: {e}"),
        )
    })?;

    let derived_hex = Zeroizing::new(hex::encode(*derived));
    let kind = if use_cryptonote {
        "cryptonote_spend_key_sc_reduce"
    } else {
        "target_wallet_seed_32b"
    };

    let mut payload = json!({
        "chain": chain,
        "derivation_domain": "parnote-target-wallet-seed-v1",
        "kind": kind,
        "warning": SPEND_AUTHORITY_WARNING,
        "secret_revealed": reveal,
    });
    if reveal {
        payload["derived_hex"] = json!(derived_hex.as_str());
    }
    Ok(payload)
}
