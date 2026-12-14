// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust, zero-unsafe, `wasm32`-compatible Solana transaction decoder,
//! `SwapTermsV3` binary parser, PDA derivation verifier, BPF Loader Upgradeable
//! `Program`/`ProgramData` decoder, `OR-02` top-level instruction extractor,
//! and anti-Sybil `host_key` normalizer (`O-01`, `O-02`, `O-11`).

use std::collections::{BTreeMap, BTreeSet};

use curve25519_dalek::edwards::CompressedEdwardsY;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::memo::{ParsedPnq1Memo, SPL_MEMO_V2_PROGRAM_ID};

pub const COMPUTE_BUDGET_PROGRAM_ID: &str = "ComputeBudget111111111111111111111111111111";
pub const BPF_LOADER_UPGRADEABLE_ID: &str = "BPFLoaderUpgradeab1e11111111111111111111111";
pub const TERMS_TAG: &[u8] = b"parnote-terms-v3";
pub const ESCROW_STATE_SEED: &[u8] = b"escrow-state";
pub const SWAP_TERMS_V3_LEN: usize = 308;
pub const PROGRAM_DATA_META_LEN: usize = 45;
pub const MIN_CLAIM_DELAY_SLOTS: u64 = 150;

const SHARED_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "co.kr",
    "com.br",
    "com.mx",
    "com.ar",
    "com.cn",
    "com.hk",
    "com.tw",
    "com.sg",
    "co.in",
    "co.za",
    "com.tr",
    "co.il",
    "com.ua",
    "co.id",
    "com.my",
    "com.ph",
    "com.vn",
    "com.pl",
    "com.ru",
    "eu.org",
    "workers.dev",
    "pages.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "github.io",
    "gitlab.io",
    "onrender.com",
    "fly.dev",
    "appspot.com",
    "web.app",
    "firebaseapp.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "r2.dev",
    "deno.dev",
    "replit.app",
    "railway.app",
    "glitch.me",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "duckdns.org",
    "no-ip.org",
    "dynu.net",
];

/// Reduces an endpoint URL to `scheme://host[:port]/<redacted>` (stripping
/// userinfo, path, query string, and fragment) so keyed RPC URLs never leak in
/// error strings or logs.
pub fn redact_rpc_url(raw: &str) -> String {
    let Some((scheme, rest)) = raw.trim().split_once("://") else {
        return "<redacted-url>".into();
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if scheme.is_empty()
        || hostport.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return "<redacted-url>".into();
    }
    format!("{}://{}/<redacted>", scheme.to_ascii_lowercase(), hostport)
}

/// Anti-Sybil registrable host key matching `parnote_sdk_core::rpc::host_key`.
pub fn host_key(raw_url: &str) -> Result<String, String> {
    let shown = redact_rpc_url(raw_url);
    let u = url::Url::parse(raw_url)
        .map_err(|e| format!("endpoint URL '{shown}' does not parse: {e}"))?;
    if !matches!(u.scheme(), "http" | "https" | "ws" | "wss") {
        return Err(format!("endpoint URL scheme '{}' not allowed", u.scheme()));
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("endpoint URL must not carry userinfo".into());
    }
    if u.fragment().is_some() {
        return Err("endpoint URL must not carry a fragment".into());
    }
    match u.host() {
        Some(url::Host::Ipv4(a)) => {
            let o = a.octets();
            Ok(format!("ip4:{}.{}.{}.0/24", o[0], o[1], o[2]))
        }
        Some(url::Host::Ipv6(a)) => {
            let s = a.segments();
            Ok(format!("ip6:{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
        Some(url::Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if !d.is_ascii() || d.is_empty() {
                return Err(format!("endpoint host '{d}' is not an ASCII DNS name"));
            }
            let labels: Vec<&str> = d.split('.').collect();
            if labels.iter().any(|l| l.is_empty()) {
                return Err(format!("endpoint host '{d}' has an empty label"));
            }
            if d == "onion" {
                return Err("bare .onion host is invalid".into());
            }
            if d.ends_with(".onion") {
                if labels.len() < 2 {
                    return Err("bare .onion host is invalid".into());
                }
                return Ok(format!("{}.onion", labels[labels.len() - 2]));
            }
            if labels.len() <= 2 {
                return Ok(d);
            }
            let last2 = labels[labels.len() - 2..].join(".");
            let keep = if SHARED_SUFFIXES.contains(&last2.as_str()) {
                3
            } else {
                2
            };
            Ok(labels[labels.len().saturating_sub(keep)..].join("."))
        }
        None => Err(format!("endpoint URL '{shown}' has no host")),
    }
}

/// Decodes a canonical 32-byte base58 Solana pubkey.
pub fn decode_pubkey32(b58: &str) -> Result<[u8; 32], String> {
    let v = bs58::decode(b58)
        .into_vec()
        .map_err(|e| format!("invalid base58 pubkey '{b58}': {e}"))?;
    let arr: [u8; 32] = v
        .try_into()
        .map_err(|_| format!("pubkey '{b58}' must be 32 bytes"))?;
    if bs58::encode(arr).into_string() != b58 {
        return Err(format!("non-canonical base58 pubkey '{b58}'"));
    }
    Ok(arr)
}

/// Pure-Rust Solana `Pubkey::find_program_address` (`SHA256(seeds || bump || program_id || "ProgramDerivedAddress")`
/// strictly off the Ed25519 curve).
pub fn find_program_address(
    seeds: &[&[u8]],
    program_id: &[u8; 32],
) -> Result<([u8; 32], u8), String> {
    for bump in (0u8..=255).rev() {
        let mut h = Sha256::new();
        for s in seeds {
            h.update(s);
        }
        h.update([bump]);
        h.update(program_id);
        h.update(b"ProgramDerivedAddress");
        let digest: [u8; 32] = h.finalize().into();
        let on_curve = CompressedEdwardsY::from_slice(&digest)
            .ok()
            .and_then(|c| c.decompress())
            .is_some();
        if !on_curve {
            return Ok((digest, bump));
        }
    }
    Err("unable to derive off-curve Solana PDA".into())
}

/// Derives the `ProgramData` PDA for a BPF Loader Upgradeable program ID.
pub fn program_data_pda_b58(program_id_b58: &str) -> Result<String, String> {
    let prog = decode_pubkey32(program_id_b58)?;
    let loader = decode_pubkey32(BPF_LOADER_UPGRADEABLE_ID)?;
    let (pda, _) = find_program_address(&[&prog], &loader)?;
    Ok(bs58::encode(pda).into_string())
}

/// Finalized on-chain `ProgramData` snapshot decoded from BPF Loader Upgradeable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedProgramData {
    /// `ProgramData.slot` (last deploy/upgrade slot).
    pub deploy_slot: u64,
    /// `None` if immutable (`--final`), else base58 upgrade authority pubkey.
    pub upgrade_authority: Option<String>,
    /// Raw ELF bytes + trailing slack (`ProgramData[45..]`).
    pub elf_with_slack: Vec<u8>,
}

/// Decodes a BPF Loader Upgradeable `Program` account (36 bytes, tag `2u32 LE`)
/// and returns its linked `ProgramData` pubkey base58.
pub fn decode_program_account_to_program_data(data: &[u8]) -> Result<String, String> {
    if data.len() < 36 {
        return Err(format!("Program account too short: {} < 36", data.len()));
    }
    let tag = u32::from_le_bytes(data[0..4].try_into().expect("4"));
    if tag != 2 {
        return Err(format!("Program account state tag {tag} != 2"));
    }
    let mut pd = [0u8; 32];
    pd.copy_from_slice(&data[4..36]);
    Ok(bs58::encode(pd).into_string())
}

/// Decodes a BPF Loader Upgradeable `ProgramData` account (`>= 45` bytes, tag `3u32 LE`).
pub fn decode_program_data_account(data: &[u8]) -> Result<ObservedProgramData, String> {
    if data.len() < PROGRAM_DATA_META_LEN {
        return Err(format!(
            "ProgramData account too short: {} < {PROGRAM_DATA_META_LEN}",
            data.len()
        ));
    }
    let tag = u32::from_le_bytes(data[0..4].try_into().expect("4"));
    if tag != 3 {
        return Err(format!("ProgramData account state tag {tag} != 3"));
    }
    let deploy_slot = u64::from_le_bytes(data[4..12].try_into().expect("8"));
    let upgrade_authority = match data[12] {
        0 => None,
        1 => {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&data[13..45]);
            Some(bs58::encode(pk).into_string())
        }
        other => {
            return Err(format!(
                "invalid ProgramData upgrade_authority option tag {other}"
            ));
        }
    };
    Ok(ObservedProgramData {
        deploy_slot,
        upgrade_authority,
        elf_with_slack: data[PROGRAM_DATA_META_LEN..].to_vec(),
    })
}

/// Encodes a BPF Loader Upgradeable `Program` account (`tag = 2`, 36 bytes).
pub fn encode_program_account(program_data_b58: &str) -> Result<Vec<u8>, String> {
    let pd = decode_pubkey32(program_data_b58)?;
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&pd);
    Ok(out)
}

/// Encodes a BPF Loader Upgradeable `ProgramData` account (`tag = 3`, `45 + elf.len()` bytes).
pub fn encode_program_data_account(obs: &ObservedProgramData) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(PROGRAM_DATA_META_LEN + obs.elf_with_slack.len());
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&obs.deploy_slot.to_le_bytes());
    match &obs.upgrade_authority {
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 32]);
        }
        Some(pk_b58) => {
            let pk = decode_pubkey32(pk_b58)?;
            out.push(1);
            out.extend_from_slice(&pk);
        }
    }
    out.extend_from_slice(&obs.elf_with_slack);
    Ok(out)
}

/// Decoded `SwapTermsV3` subset + derived `EscrowState` PDA (`ESCROW_ED25519.md` Section 12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedSwapTermsV3 {
    pub asset_chain_tag: String,
    pub alice_refund_auth_b58: String,
    pub bob_claim_auth_b58: String,
    pub payout_amount: u64,
    pub claim_stipend: u64,
    pub target_amount: u64,
    /// Opaque integrator (affiliate) attribution tag at offset 304 (`0` = none);
    /// bound in `terms_hash`, never validated.
    pub integrator_id: u32,
    pub terms_hash: [u8; 32],
    pub expected_state_pda_b58: String,
}

/// Strictly decodes a 308-byte `SwapTermsV3` payload and derives its
/// `terms_hash` and `EscrowState` PDA under `adapter_program_id_b58`.
pub fn decode_swap_terms_v3(
    terms_bytes: &[u8],
    adapter_program_id_b58: &str,
) -> Result<DecodedSwapTermsV3, String> {
    if terms_bytes.len() != SWAP_TERMS_V3_LEN {
        return Err(format!(
            "SwapTermsV3 must be {SWAP_TERMS_V3_LEN} bytes, got {}",
            terms_bytes.len()
        ));
    }
    let tag_raw = &terms_bytes[0..16];
    let n = tag_raw.iter().position(|&b| b == 0).unwrap_or(16);
    if n == 0
        || tag_raw[n..].iter().any(|&b| b != 0)
        || !tag_raw[..n].iter().all(u8::is_ascii_graphic)
    {
        return Err("malformed SwapTermsV3.asset_chain_tag".into());
    }
    let asset_chain_tag = std::str::from_utf8(&tag_raw[..n])
        .map_err(|_| "non-UTF8 asset_chain_tag".to_string())?
        .to_string();

    let mut alice_pk = [0u8; 32];
    alice_pk.copy_from_slice(&terms_bytes[16..48]);
    let mut bob_pk = [0u8; 32];
    bob_pk.copy_from_slice(&terms_bytes[48..80]);

    let payout_amount = u64::from_le_bytes(terms_bytes[248..256].try_into().expect("8"));
    let claim_stipend = u64::from_le_bytes(terms_bytes[256..264].try_into().expect("8"));
    let target_amount = u64::from_le_bytes(terms_bytes[264..272].try_into().expect("8"));
    let integrator_id = u32::from_le_bytes(terms_bytes[304..308].try_into().expect("4"));

    let prog_bytes = decode_pubkey32(adapter_program_id_b58)?;
    let terms_hash: [u8; 32] = Sha256::new()
        .chain_update(TERMS_TAG)
        .chain_update(prog_bytes)
        .chain_update(terms_bytes)
        .finalize()
        .into();
    let (state_pda, _) = find_program_address(&[ESCROW_STATE_SEED, &terms_hash], &prog_bytes)?;

    Ok(DecodedSwapTermsV3 {
        asset_chain_tag,
        alice_refund_auth_b58: bs58::encode(alice_pk).into_string(),
        bob_claim_auth_b58: bs58::encode(bob_pk).into_string(),
        payout_amount,
        claim_stipend,
        target_amount,
        integrator_id,
        terms_hash,
        expected_state_pda_b58: bs58::encode(state_pda).into_string(),
    })
}

/// Helper encoding a wire-valid 308-byte `SwapTermsV3` payload (`integrator_id = 0`) for deterministic
/// fixture generation and round-trip tests.
#[allow(clippy::too_many_arguments)]
pub fn encode_swap_terms_v3_minimal(
    asset_chain_tag: &str,
    alice_refund_auth_b58: &str,
    bob_claim_auth_b58: &str,
    payout_amount: u64,
    claim_stipend: u64,
    target_amount: u64,
    salt_seed: u8,
) -> Result<[u8; SWAP_TERMS_V3_LEN], String> {
    let tag_b = asset_chain_tag.as_bytes();
    if tag_b.is_empty() || tag_b.len() > 16 || !tag_b.iter().all(u8::is_ascii_graphic) {
        return Err("invalid asset_chain_tag".into());
    }
    let alice = decode_pubkey32(alice_refund_auth_b58)?;
    let bob = decode_pubkey32(bob_claim_auth_b58)?;
    let mut t = [0u8; SWAP_TERMS_V3_LEN];
    t[0..tag_b.len()].copy_from_slice(tag_b);
    t[16..48].copy_from_slice(&alice);
    t[48..80].copy_from_slice(&bob);
    t[208..224].fill(salt_seed);
    t[224..240].fill(salt_seed.wrapping_add(1));
    t[240..248].copy_from_slice(&500_000u64.to_le_bytes());
    t[248..256].copy_from_slice(&payout_amount.to_le_bytes());
    t[256..264].copy_from_slice(&claim_stipend.to_le_bytes());
    t[264..272].copy_from_slice(&target_amount.to_le_bytes());
    t[272..280].copy_from_slice(&1_900_001_000i64.to_le_bytes());
    t[280..288].copy_from_slice(&1_900_006_000i64.to_le_bytes());
    t[288..296].copy_from_slice(&1_900_030_000i64.to_le_bytes());
    t[296..300].copy_from_slice(&3_600u32.to_le_bytes());
    t[300..304].copy_from_slice(&20u32.to_le_bytes());
    Ok(t)
}

/// Top-level decoded Solana instruction from a finalized transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopLevelInstruction {
    pub program_id: String,
    pub accounts: Vec<String>,
    pub data: Vec<u8>,
}

/// Escrows' `SwapTermsV3` subset needed for strict realized-ratio and signer cross-checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedSwapTerms {
    pub asset_chain_tag: String,
    pub state_pda_b58: String,
    pub payout_amount: u64,
    pub target_amount: u64,
    /// Optional `alice_refund_auth` pubkey decoded from raw `SwapTermsV3` (`O-02`).
    pub alice_refund_auth_b58: Option<String>,
    /// Optional `bob_claim_auth` pubkey decoded from raw `SwapTermsV3` (`O-02`).
    pub bob_claim_auth_b58: Option<String>,
}

/// Escrow instruction kind observed in a finalized transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EscrowTxEvent {
    Init {
        terms: IndexedSwapTerms,
    },
    SetReady {
        state_pda_b58: String,
        signer_b58: Option<String>,
    },
    Claim {
        state_pda_b58: String,
        signer_b58: Option<String>,
    },
    Other {
        state_pda_b58: String,
    },
}

/// Finalized transaction input to the strict oracle indexer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedTx {
    pub slot: u64,
    pub signature: String,
    pub meta_err: Option<String>,
    /// Top-level instructions ONLY.
    pub instructions: Vec<TopLevelInstruction>,
    /// Inner CPI instructions (NEVER parsed for memos).
    pub inner_instructions: Vec<TopLevelInstruction>,
    /// `meta.logMessages` (NEVER parsed for memos).
    pub log_messages: Vec<String>,
    /// Decoded escrow event for the single registered escrow ix (if any).
    pub decoded_escrow: Option<(String, usize, EscrowTxEvent)>,
}

/// Reason a memo-bearing transaction was rejected by the strict indexer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexerRejectReason {
    MetaError,
    UnregisteredAdapter,
    MultipleEscrowInstructions,
    MultipleMemoInstructions,
    NonZeroMemoAccounts,
    MemoWrongPosition,
    MemoNotLastInstruction,
    ForbiddenAuxiliaryInstruction,
    InvalidPnq1Memo(String),
    MemoOnForbiddenEscrowIx,
    TermsCrossCheckFailed(String),
    UnauthorizedSigner,
}

/// Extracted memo state for one validated transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedTx {
    pub slot: u64,
    pub adapter_program_id: String,
    pub event: EscrowTxEvent,
    pub memo: Option<ParsedPnq1Memo>,
}

/// Parses a standard Solana JSON-RPC `getTransaction` result object
/// (`encoding: "json"`, `maxSupportedTransactionVersion: 0`) into a strict
/// [`FinalizedTx`], decoding `SwapTermsV3` binary instruction data, checking
/// PDA derivation (`ESCROW_ED25519.md`), verifying transaction signer keys for
/// `set_ready` and `claim`, and ignoring `meta.innerInstructions` and
/// `meta.logMessages` (`O-01`, `O-02`).
pub fn parse_raw_solana_tx_json(
    raw_tx: &Value,
    registered_adapters: &BTreeMap<String, u16>,
) -> Result<FinalizedTx, String> {
    let slot = raw_tx
        .get("slot")
        .and_then(Value::as_u64)
        .ok_or_else(|| "raw getTransaction missing slot".to_string())?;
    let tx_obj = raw_tx
        .get("transaction")
        .ok_or_else(|| "raw getTransaction missing transaction".to_string())?;
    let signature = tx_obj
        .get("signatures")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let meta = raw_tx.get("meta");
    let meta_err = meta
        .and_then(|m| m.get("err"))
        .filter(|e| !e.is_null())
        .map(|e| e.to_string());

    let msg = tx_obj
        .get("message")
        .ok_or_else(|| "raw getTransaction missing transaction.message".to_string())?;
    let num_required_sigs = msg
        .get("header")
        .and_then(|h| h.get("numRequiredSignatures"))
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;

    let mut account_keys: Vec<String> = Vec::new();
    let mut signers: BTreeSet<String> = BTreeSet::new();
    if let Some(arr) = msg.get("accountKeys").and_then(Value::as_array) {
        for (idx, item) in arr.iter().enumerate() {
            if let Some(s) = item.as_str() {
                account_keys.push(s.to_string());
                if idx < num_required_sigs {
                    signers.insert(s.to_string());
                }
            } else if let Some(obj) = item.as_object()
                && let Some(pk) = obj.get("pubkey").and_then(Value::as_str)
            {
                account_keys.push(pk.to_string());
                if obj.get("signer").and_then(Value::as_bool) == Some(true)
                    || idx < num_required_sigs
                {
                    signers.insert(pk.to_string());
                }
            }
        }
    }
    // Append ALT loaded addresses (writable then readonly) per Solana v0 spec.
    if let Some(loaded) = meta.and_then(|m| m.get("loadedAddresses")) {
        for section in ["writable", "readonly"] {
            if let Some(arr) = loaded.get(section).and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        account_keys.push(s.to_string());
                    }
                }
            }
        }
    }

    let raw_ixs = msg
        .get("instructions")
        .and_then(Value::as_array)
        .ok_or_else(|| "raw getTransaction missing message.instructions".to_string())?;

    let mut instructions = Vec::with_capacity(raw_ixs.len());
    for ix in raw_ixs {
        let program_id = if let Some(pid_idx) = ix.get("programIdIndex").and_then(Value::as_u64) {
            account_keys
                .get(pid_idx as usize)
                .cloned()
                .ok_or_else(|| format!("instruction programIdIndex {pid_idx} out of range"))?
        } else if let Some(pid_str) = ix.get("programId").and_then(Value::as_str) {
            pid_str.to_string()
        } else {
            return Err("instruction missing programIdIndex/programId".into());
        };

        let mut accounts = Vec::new();
        if let Some(acc_arr) = ix.get("accounts").and_then(Value::as_array) {
            for a in acc_arr {
                if let Some(ai) = a.as_u64() {
                    let pk = account_keys
                        .get(ai as usize)
                        .cloned()
                        .ok_or_else(|| format!("instruction account index {ai} out of range"))?;
                    accounts.push(pk);
                } else if let Some(s) = a.as_str() {
                    accounts.push(s.to_string());
                }
            }
        }

        let data = if let Some(data_b58) = ix.get("data").and_then(Value::as_str) {
            if data_b58.is_empty() {
                Vec::new()
            } else {
                bs58::decode(data_b58)
                    .into_vec()
                    .map_err(|e| format!("instruction base58 data decode error: {e}"))?
            }
        } else {
            Vec::new()
        };

        instructions.push(TopLevelInstruction {
            program_id,
            accounts,
            data,
        });
    }

    // Decode registered adapter instruction if exactly one is present
    let mut escrow_matches: Vec<(String, usize, EscrowTxEvent)> = Vec::new();
    for (idx, ix) in instructions.iter().enumerate() {
        if !registered_adapters.contains_key(&ix.program_id) {
            continue;
        }
        let Some(&disc) = ix.data.first() else {
            continue;
        };
        let event = match disc {
            // open_swap_public (0x00) or create_swap (0x09): [1B disc || 308B SwapTermsV3]
            0x00 | 0x09 if ix.data.len() == 1 + SWAP_TERMS_V3_LEN && ix.accounts.len() >= 2 => {
                let decoded = decode_swap_terms_v3(&ix.data[1..], &ix.program_id)?;
                // Verify the instruction's state account matches the derived PDA!
                if ix.accounts[1] != decoded.expected_state_pda_b58 {
                    return Err(format!(
                        "init instruction state account '{}' != derived PDA '{}'",
                        ix.accounts[1], decoded.expected_state_pda_b58
                    ));
                }
                EscrowTxEvent::Init {
                    terms: IndexedSwapTerms {
                        asset_chain_tag: decoded.asset_chain_tag,
                        state_pda_b58: decoded.expected_state_pda_b58,
                        payout_amount: decoded.payout_amount,
                        target_amount: decoded.target_amount,
                        alice_refund_auth_b58: Some(decoded.alice_refund_auth_b58),
                        bob_claim_auth_b58: Some(decoded.bob_claim_auth_b58),
                    },
                }
            }
            // set_ready (0x01): accounts[0] = state, accounts[1] = alice_refund_auth (signer)
            0x01 if ix.data.len() == 1 && ix.accounts.len() >= 2 => {
                let signer = ix.accounts[1].clone();
                if !signers.contains(&signer) {
                    return Err(format!("set_ready auth '{}' did not sign tx", signer));
                }
                EscrowTxEvent::SetReady {
                    state_pda_b58: ix.accounts[0].clone(),
                    signer_b58: Some(signer),
                }
            }
            // claim (0x02): [0x02 || s_b (32 B)], accounts[0] = state, accounts[1] = bob_claim_auth (signer)
            0x02 if ix.data.len() == 33 && ix.accounts.len() >= 2 => {
                let signer = ix.accounts[1].clone();
                if !signers.contains(&signer) {
                    return Err(format!("claim auth '{}' did not sign tx", signer));
                }
                EscrowTxEvent::Claim {
                    state_pda_b58: ix.accounts[0].clone(),
                    signer_b58: Some(signer),
                }
            }
            _ => EscrowTxEvent::Other {
                state_pda_b58: ix.accounts.first().cloned().unwrap_or_default(),
            },
        };
        escrow_matches.push((ix.program_id.clone(), idx, event));
    }

    let decoded_escrow = if escrow_matches.len() == 1 {
        escrow_matches.into_iter().next()
    } else {
        None
    };

    // Note: meta.innerInstructions and meta.logMessages are NEVER parsed for memos!
    Ok(FinalizedTx {
        slot,
        signature,
        meta_err,
        instructions,
        inner_instructions: Vec::new(),
        log_messages: Vec::new(),
        decoded_escrow,
    })
}

/// Validates a single finalized transaction under all `OR-02` & `O-11` structural rules:
/// - `meta.err == None`
/// - Exactly 1 registered escrow instruction at top-level index `i`
/// - Optional 1 0-account SPL Memo v2 instruction strictly at `i + 1` AND strictly
///   the LAST top-level instruction (`memo_idx == instructions.len() - 1`)
/// - Zero non-ComputeBudget auxiliary instructions when a memo is present
/// - Valid `PNQ1` memo on `SetReady` or `Claim` ONLY
pub fn extract_transaction(
    tx: &FinalizedTx,
    registered_adapters: &BTreeMap<String, u16>,
) -> Result<ExtractedTx, IndexerRejectReason> {
    if tx.meta_err.is_some() {
        return Err(IndexerRejectReason::MetaError);
    }

    // Explicitly ignore `tx.inner_instructions` and `tx.log_messages`!
    let _ = (&tx.inner_instructions, &tx.log_messages);

    let Some((adapter_pid, escrow_idx, event)) = &tx.decoded_escrow else {
        return Err(IndexerRejectReason::UnregisteredAdapter);
    };
    if !registered_adapters.contains_key(adapter_pid) {
        return Err(IndexerRejectReason::UnregisteredAdapter);
    }
    if *escrow_idx >= tx.instructions.len()
        || tx.instructions[*escrow_idx].program_id != *adapter_pid
    {
        return Err(IndexerRejectReason::UnregisteredAdapter);
    }

    let mut escrow_count = 0usize;
    let mut memo_indices = Vec::new();
    let mut aux_found = false;

    for (idx, ix) in tx.instructions.iter().enumerate() {
        if registered_adapters.contains_key(&ix.program_id) {
            escrow_count += 1;
        } else if ix.program_id == SPL_MEMO_V2_PROGRAM_ID {
            memo_indices.push(idx);
        } else if ix.program_id == COMPUTE_BUDGET_PROGRAM_ID {
            // Allowed ComputeBudget instruction
        } else {
            aux_found = true;
        }
    }

    if escrow_count != 1 {
        return Err(IndexerRejectReason::MultipleEscrowInstructions);
    }
    if memo_indices.len() > 1 {
        return Err(IndexerRejectReason::MultipleMemoInstructions);
    }

    let memo = if let Some(&memo_idx) = memo_indices.first() {
        if aux_found {
            return Err(IndexerRejectReason::ForbiddenAuxiliaryInstruction);
        }
        if !matches!(
            event,
            EscrowTxEvent::SetReady { .. } | EscrowTxEvent::Claim { .. }
        ) {
            return Err(IndexerRejectReason::MemoOnForbiddenEscrowIx);
        }
        // Strictly at top-level index i + 1 immediately following the escrow ix at i!
        if memo_idx != escrow_idx + 1 {
            return Err(IndexerRejectReason::MemoWrongPosition);
        }
        // O-11: Memo MUST be strictly the LAST top-level instruction!
        if memo_idx + 1 != tx.instructions.len() {
            return Err(IndexerRejectReason::MemoNotLastInstruction);
        }
        let memo_ix = &tx.instructions[memo_idx];
        if !memo_ix.accounts.is_empty() {
            return Err(IndexerRejectReason::NonZeroMemoAccounts);
        }
        let parsed =
            ParsedPnq1Memo::parse(&memo_ix.data).map_err(IndexerRejectReason::InvalidPnq1Memo)?;
        Some(parsed)
    } else {
        None
    };

    Ok(ExtractedTx {
        slot: tx.slot,
        adapter_program_id: adapter_pid.clone(),
        event: event.clone(),
        memo,
    })
}

/// Extracts the underlying finalized escrow lifecycle event even if an attached
/// memo was malformed/rejected (`O-11`), so malformed-memo swaps are STILL
/// counted in `eligible_swaps` (the `memo_coverage_bps` denominator) while
/// contributing `memo = None` and incrementing `rejected_tx_count`.
pub fn extract_escrow_event_with_malformed_memo_fallback(
    tx: &FinalizedTx,
    registered_adapters: &BTreeMap<String, u16>,
) -> Option<(ExtractedTx, bool)> {
    match extract_transaction(tx, registered_adapters) {
        Ok(ex) => Some((ex, false)),
        Err(
            IndexerRejectReason::InvalidPnq1Memo(_)
            | IndexerRejectReason::MemoWrongPosition
            | IndexerRejectReason::MemoNotLastInstruction
            | IndexerRejectReason::NonZeroMemoAccounts
            | IndexerRejectReason::MultipleMemoInstructions
            | IndexerRejectReason::ForbiddenAuxiliaryInstruction
            | IndexerRejectReason::MemoOnForbiddenEscrowIx,
        ) => {
            if tx.meta_err.is_some() {
                return None;
            }
            let (adapter_pid, escrow_idx, event) = tx.decoded_escrow.as_ref()?;
            if !registered_adapters.contains_key(adapter_pid)
                || *escrow_idx >= tx.instructions.len()
                || tx.instructions[*escrow_idx].program_id != *adapter_pid
            {
                return None;
            }
            // Only count valid single-escrow Init/SetReady/Claim in lifecycle denominator.
            let escrow_count = tx
                .instructions
                .iter()
                .filter(|ix| registered_adapters.contains_key(&ix.program_id))
                .count();
            if escrow_count != 1 {
                return None;
            }
            Some((
                ExtractedTx {
                    slot: tx.slot,
                    adapter_program_id: adapter_pid.clone(),
                    event: event.clone(),
                    memo: None,
                },
                true,
            ))
        }
        Err(_) => None,
    }
}

/// Extracts finalized escrow lifecycle events for `eligible_swaps` denominator
/// accounting (`O-11`), including multi-escrow transactions (`escrow_count > 1`)
/// whose memos are strictly rejected (`OR-02`).
///
/// Returns `(events, rejected_memo_or_structure)`:
/// - Single-escrow valid transactions return `(vec![ex], false)` with any valid memo.
/// - Single-escrow malformed-memo transactions return `(vec![ex_no_memo], true)`.
/// - Multi-escrow finalized transactions (`meta_err.is_none()`) NEVER contribute
///   memos (`memo = None`, `rejected = true`) but STILL yield every decodable
///   top-level `Init`/`SetReady`/`Claim` event so batching swaps into one
///   transaction cannot evade `eligible_swap_count` or inflate `memo_coverage_bps`.
pub fn extract_escrow_events_for_accounting(
    tx: &FinalizedTx,
    registered_adapters: &BTreeMap<String, u16>,
) -> (Vec<ExtractedTx>, bool) {
    if tx.meta_err.is_some() {
        return (Vec::new(), true);
    }
    if let Some((ex, had_malformed_memo)) =
        extract_escrow_event_with_malformed_memo_fallback(tx, registered_adapters)
    {
        return (vec![ex], had_malformed_memo);
    }

    let escrow_indices: Vec<usize> = tx
        .instructions
        .iter()
        .enumerate()
        .filter_map(|(idx, ix)| {
            registered_adapters
                .contains_key(&ix.program_id)
                .then_some(idx)
        })
        .collect();
    if escrow_indices.len() <= 1 {
        return (Vec::new(), true);
    }

    let mut events = Vec::new();
    for idx in escrow_indices {
        let ix = &tx.instructions[idx];
        let decoded_event = match ix.data.first().copied() {
            Some(0x00 | 0x09)
                if ix.data.len() == 1 + SWAP_TERMS_V3_LEN && ix.accounts.len() >= 2 =>
            {
                decode_swap_terms_v3(&ix.data[1..], &ix.program_id)
                    .ok()
                    .filter(|d| ix.accounts[1] == d.expected_state_pda_b58)
                    .map(|decoded| EscrowTxEvent::Init {
                        terms: IndexedSwapTerms {
                            asset_chain_tag: decoded.asset_chain_tag,
                            state_pda_b58: decoded.expected_state_pda_b58,
                            payout_amount: decoded.payout_amount,
                            target_amount: decoded.target_amount,
                            alice_refund_auth_b58: Some(decoded.alice_refund_auth_b58),
                            bob_claim_auth_b58: Some(decoded.bob_claim_auth_b58),
                        },
                    })
            }
            Some(0x01) if ix.data.len() == 1 && ix.accounts.len() >= 2 => {
                Some(EscrowTxEvent::SetReady {
                    state_pda_b58: ix.accounts[0].clone(),
                    signer_b58: Some(ix.accounts[1].clone()),
                })
            }
            Some(0x02) if ix.data.len() == 33 && ix.accounts.len() >= 2 => {
                Some(EscrowTxEvent::Claim {
                    state_pda_b58: ix.accounts[0].clone(),
                    signer_b58: Some(ix.accounts[1].clone()),
                })
            }
            _ => tx
                .decoded_escrow
                .as_ref()
                .filter(|(pid, eidx, _)| *eidx == idx && pid == &ix.program_id)
                .map(|(_, _, ev)| ev.clone()),
        };

        if let Some(event) = decoded_event {
            events.push(ExtractedTx {
                slot: tx.slot,
                adapter_program_id: ix.program_id.clone(),
                event,
                memo: None,
            });
        }
    }

    (events, true)
}
