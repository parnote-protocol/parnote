// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict detached Ed25519 verification and two-tier root -> delegated key chain
//! validation for `parnote-oracle-v1` snapshots (`ORACLE_AND_MEMO.md` Section 9, `O-08`).

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::jcs::{canonical_json, parse_integer_json, reject_floats};

pub const DELEGATION_DOMAIN: &str = "parnote-oracle-delegation-v1";
pub const DELEGATION_SIGN_PREFIX: &[u8] = b"parnote-oracle-delegation-v1\x00";
pub const SNAPSHOT_DOMAIN: &str = "parnote-oracle-v1";
pub const SNAPSHOT_SIGN_PREFIX: &[u8] = b"parnote-oracle-v1\x00";
pub const SNAPSHOT_VERSION: u64 = 1;
pub const MIN_SNAPSHOT_TTL_S: i64 = 180;
pub const MAX_SNAPSHOT_TTL_S: i64 = 300;
/// Maximum permitted future timestamp skew relative to verifier wall clock (`O-08`).
pub const MAX_FUTURE_TIMESTAMP_SKEW_S: i64 = 60;
pub const GENESIS_PREV_SNAPSHOT_SHA256: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Pinned devnet offline root pubkey compiled into `parnote-oracle-verify` (`O-08`):
/// the live `oracle-api-dev.parnote.org` root chosen at the Gate 3 VPS rollout
/// (`G3-F10`; the earlier `5oNDL3sw...` pin had no held private key). Tests may
/// override explicitly via `--override-root`.
pub const DEV_ROOT_PUBKEY: &str = "Dbwbot2XH6J9JDhvgBZT7iJsxxMupQj1Dq5g7qHiD1zp";
/// Unpinned Phase-5 mainnet offline root pubkey placeholder (fails closed until
/// Phase 5 deployment pins the real offline mainnet root key, `O-08`).
pub const PROD_ROOT_PUBKEY: &str = "UNPINNED_PHASE5_PROD_ROOT_PUBKEY";
/// Standard Solana devnet cluster genesis hash.
pub const DEVNET_GENESIS_HASH: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
/// Standard Solana mainnet-beta cluster genesis hash.
pub const MAINNET_GENESIS_HASH: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";

/// Distinct oracle environments with separate pinned offline root keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OracleEnv {
    Dev,
    Prod,
}

impl OracleEnv {
    pub fn as_str(self) -> &'static str {
        match self {
            OracleEnv::Dev => "dev",
            OracleEnv::Prod => "prod",
        }
    }

    pub fn pinned_genesis_hash(self) -> &'static str {
        match self {
            OracleEnv::Dev => DEVNET_GENESIS_HASH,
            OracleEnv::Prod => MAINNET_GENESIS_HASH,
        }
    }
}

/// Pinned verifier policy: separate `dev` and `prod` offline root keys and
/// expected Solana cluster genesis hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationPolicy {
    pub env: OracleEnv,
    pub dev_root_pubkey_b58: String,
    pub prod_root_pubkey_b58: String,
    pub expected_cluster_genesis_hash: String,
}

impl VerificationPolicy {
    /// Constructs a policy from compiled-in pinned root keys and cluster genesis hashes.
    pub fn pinned(env: OracleEnv) -> Self {
        Self {
            env,
            dev_root_pubkey_b58: DEV_ROOT_PUBKEY.to_string(),
            prod_root_pubkey_b58: PROD_ROOT_PUBKEY.to_string(),
            expected_cluster_genesis_hash: env.pinned_genesis_hash().to_string(),
        }
    }

    pub fn expected_root_pubkey(&self) -> &str {
        match self.env {
            OracleEnv::Dev => &self.dev_root_pubkey_b58,
            OracleEnv::Prod => &self.prod_root_pubkey_b58,
        }
    }
}

/// Previously verified chain tip for anti-rollback and hash-chain checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrevSnapshotState {
    pub sequence: u64,
    pub payload_sha256_hex: String,
}

/// Verified snapshot metadata and canonical JCS bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedSnapshot {
    pub env: OracleEnv,
    pub sequence: u64,
    pub timestamp: i64,
    pub expires_at: i64,
    pub window_start_slot: u64,
    pub finalized_slot: u64,
    pub finalized_blockhash: String,
    pub claims_root_sha256: String,
    pub registry_sha256: String,
    pub prev_snapshot_sha256: String,
    pub payload_jcs: String,
    pub payload_sha256_hex: String,
    pub delegated_pubkey_b58: String,
    pub payload: Value,
}

/// Strict RFC 8032 Ed25519 signature verification (`verify_strict`).
pub fn verify_ed25519_strict(
    pubkey_b58: &str,
    message: &[u8],
    sig_hex: &str,
) -> Result<(), String> {
    let pk_vec = bs58::decode(pubkey_b58)
        .into_vec()
        .map_err(|e| format!("invalid base58 pubkey: {e}"))?;
    let pk_bytes: [u8; 32] = pk_vec
        .try_into()
        .map_err(|_| "pubkey must be 32 bytes".to_string())?;
    if bs58::encode(pk_bytes).into_string() != pubkey_b58 {
        return Err("non-canonical base58 pubkey".into());
    }
    let vk = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e}"))?;
    if vk.is_weak() {
        return Err("small-order Ed25519 verifying key rejected".into());
    }
    let sig_vec = hex::decode(sig_hex).map_err(|e| format!("invalid signature hex: {e}"))?;
    let sig_bytes: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(message, &sig)
        .map_err(|e| format!("Ed25519 strict verification failed: {e}"))
}

/// Builds the exact delegation signature preimage.
pub fn delegation_preimage(delegation_payload: &Value) -> Result<Vec<u8>, String> {
    let jcs = canonical_json(delegation_payload)?;
    let mut msg = Vec::with_capacity(DELEGATION_SIGN_PREFIX.len() + jcs.len());
    msg.extend_from_slice(DELEGATION_SIGN_PREFIX);
    msg.extend_from_slice(jcs.as_bytes());
    Ok(msg)
}

/// Builds the exact snapshot signature preimage.
pub fn snapshot_preimage(snapshot_payload: &Value) -> Result<(String, Vec<u8>), String> {
    let jcs = canonical_json(snapshot_payload)?;
    let mut msg = Vec::with_capacity(SNAPSHOT_SIGN_PREFIX.len() + jcs.len());
    msg.extend_from_slice(SNAPSHOT_SIGN_PREFIX);
    msg.extend_from_slice(jcs.as_bytes());
    Ok((jcs, msg))
}

/// Parses raw JSON snapshot text (rejecting any float literals, unsafe ints,
/// and duplicate keys) and verifies the full two-tier root -> delegated key
/// chain, cluster genesis hash, TTL (`180..=300 s`), future-timestamp bound
/// (`<= now_utc + 60`), expiry, contiguous monotonic `sequence`, and
/// `prev_snapshot_sha256` (`O-08`).
pub fn verify_snapshot_raw(
    raw_json: &str,
    policy: &VerificationPolicy,
    prev: Option<&PrevSnapshotState>,
    now_utc: i64,
) -> Result<VerifiedSnapshot, String> {
    let doc = parse_integer_json(raw_json)?;
    verify_snapshot_value(&doc, policy, prev, now_utc)
}

/// Verifies a contiguous sequence of snapshots in order starting from optional
/// anchor `prev`, verifying cryptographic `prev_snapshot_sha256` linkage across
/// every intermediate step (`O-08`).
pub fn verify_snapshot_chain(
    raw_snapshots: &[&str],
    policy: &VerificationPolicy,
    initial_prev: Option<&PrevSnapshotState>,
    now_utc: i64,
) -> Result<Vec<VerifiedSnapshot>, String> {
    if raw_snapshots.is_empty() {
        return Err("snapshot chain cannot be empty".into());
    }
    let mut verified = Vec::with_capacity(raw_snapshots.len());
    let mut cur_prev = initial_prev.cloned();
    for raw in raw_snapshots {
        let v = verify_snapshot_raw(raw, policy, cur_prev.as_ref(), now_utc)?;
        cur_prev = Some(PrevSnapshotState {
            sequence: v.sequence,
            payload_sha256_hex: v.payload_sha256_hex.clone(),
        });
        verified.push(v);
    }
    Ok(verified)
}

/// Verifies a parsed snapshot [`Value`].
pub fn verify_snapshot_value(
    doc: &Value,
    policy: &VerificationPolicy,
    prev: Option<&PrevSnapshotState>,
    now_utc: i64,
) -> Result<VerifiedSnapshot, String> {
    reject_floats(doc)?;
    let obj = doc
        .as_object()
        .ok_or_else(|| "snapshot root must be JSON object".to_string())?;
    let delegation = obj
        .get("delegation")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing delegation object".to_string())?;
    let del_payload = delegation
        .get("payload")
        .ok_or_else(|| "missing delegation.payload".to_string())?;
    let del_sig = delegation
        .get("root_signature")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing delegation.root_signature".to_string())?;
    let payload = obj
        .get("payload")
        .ok_or_else(|| "missing payload".to_string())?;
    let snap_sig = obj
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing signature".to_string())?;

    // 1. Validate delegation fields & root key pin
    let del_obj = del_payload
        .as_object()
        .ok_or_else(|| "delegation.payload must be object".to_string())?;
    let del_domain = req_str(del_obj, "domain")?;
    if del_domain != DELEGATION_DOMAIN {
        return Err(format!("invalid delegation domain '{del_domain}'"));
    }
    let del_env = req_str(del_obj, "env")?;
    if del_env != policy.env.as_str() {
        return Err(format!(
            "delegation env '{del_env}' != expected '{}'",
            policy.env.as_str()
        ));
    }
    let root_pubkey = req_str(del_obj, "root_pubkey")?;
    if root_pubkey != policy.expected_root_pubkey() {
        return Err(format!(
            "delegation root_pubkey '{root_pubkey}' does not match pinned {} root key",
            policy.env.as_str()
        ));
    }
    let del_genesis = req_str(del_obj, "cluster_genesis_hash")?;
    if del_genesis != policy.expected_cluster_genesis_hash {
        return Err(format!(
            "delegation cluster_genesis_hash '{del_genesis}' != expected '{}'",
            policy.expected_cluster_genesis_hash
        ));
    }
    let delegated_pubkey = req_str(del_obj, "delegated_pubkey")?;
    let del_not_before = req_i64(del_obj, "not_before")?;
    let del_expires_at = req_i64(del_obj, "expires_at")?;
    if del_not_before > del_expires_at {
        return Err("delegation not_before > expires_at".into());
    }

    // Verify offline root signature strictly
    let del_msg = delegation_preimage(del_payload)?;
    verify_ed25519_strict(root_pubkey, &del_msg, del_sig)?;

    // 2. Validate snapshot payload fields
    let pay_obj = payload
        .as_object()
        .ok_or_else(|| "payload must be object".to_string())?;
    let domain = req_str(pay_obj, "domain")?;
    if domain != SNAPSHOT_DOMAIN {
        return Err(format!("invalid snapshot domain '{domain}'"));
    }
    let version = req_u64(pay_obj, "version")?;
    if version != SNAPSHOT_VERSION {
        return Err(format!("unsupported snapshot version {version}"));
    }
    let pay_env = req_str(pay_obj, "env")?;
    if pay_env != policy.env.as_str() {
        return Err(format!(
            "payload env '{pay_env}' != expected '{}'",
            policy.env.as_str()
        ));
    }
    let pay_genesis = req_str(pay_obj, "cluster_genesis_hash")?;
    if pay_genesis != policy.expected_cluster_genesis_hash {
        return Err(format!(
            "payload cluster_genesis_hash '{pay_genesis}' != expected '{}'",
            policy.expected_cluster_genesis_hash
        ));
    }
    let timestamp = req_i64(pay_obj, "timestamp")?;
    let expires_at = req_i64(pay_obj, "expires_at")?;
    let ttl = expires_at
        .checked_sub(timestamp)
        .ok_or_else(|| "snapshot expires_at - timestamp overflow".to_string())?;
    if !(MIN_SNAPSHOT_TTL_S..=MAX_SNAPSHOT_TTL_S).contains(&ttl) {
        return Err(format!(
            "snapshot TTL {ttl}s outside required {MIN_SNAPSHOT_TTL_S}..={MAX_SNAPSHOT_TTL_S}s"
        ));
    }
    // O-08: Bound future timestamps to now_utc + 60s.
    if timestamp > now_utc.saturating_add(MAX_FUTURE_TIMESTAMP_SKEW_S) {
        return Err(format!(
            "snapshot timestamp {timestamp} exceeds future skew bound now_utc + {MAX_FUTURE_TIMESTAMP_SKEW_S} ({})",
            now_utc.saturating_add(MAX_FUTURE_TIMESTAMP_SKEW_S)
        ));
    }
    if timestamp < del_not_before || timestamp > del_expires_at {
        return Err("snapshot timestamp outside delegation validity window".into());
    }
    if now_utc >= expires_at {
        return Err(format!(
            "snapshot expired: now_utc {now_utc} >= expires_at {expires_at}"
        ));
    }

    let sequence = req_u64(pay_obj, "sequence")?;
    if sequence == 0 {
        return Err("snapshot sequence must be >= 1".into());
    }
    let prev_snapshot_sha256 = req_str(pay_obj, "prev_snapshot_sha256")?;
    validate_sha256_hex(prev_snapshot_sha256, "prev_snapshot_sha256")?;
    let claims_root_sha256 = req_str(pay_obj, "claims_root_sha256")?;
    validate_sha256_hex(claims_root_sha256, "claims_root_sha256")?;
    let registry_sha256 = req_str(pay_obj, "registry_sha256")?;
    validate_sha256_hex(registry_sha256, "registry_sha256")?;

    let window_start_slot = req_u64(pay_obj, "window_start_slot")?;
    let finalized_slot = req_u64(pay_obj, "finalized_slot")?;
    if window_start_slot > finalized_slot {
        return Err("window_start_slot > finalized_slot".into());
    }
    let finalized_blockhash = req_str(pay_obj, "finalized_blockhash")?;
    if finalized_blockhash.is_empty() {
        return Err("finalized_blockhash must be non-empty".into());
    }

    // 3. O-08: Strict genesis prev_snapshot_sha256 & contiguous chain verification!
    if sequence == 1 {
        if prev_snapshot_sha256 != GENESIS_PREV_SNAPSHOT_SHA256 {
            return Err("sequence == 1 must carry all-zero prev_snapshot_sha256".into());
        }
    } else if prev_snapshot_sha256 == GENESIS_PREV_SNAPSHOT_SHA256 {
        return Err(format!(
            "sequence {sequence} != 1 must NOT carry all-zero prev_snapshot_sha256"
        ));
    }

    if let Some(p) = prev {
        if sequence <= p.sequence {
            return Err(format!(
                "snapshot sequence rollback: {sequence} <= {}",
                p.sequence
            ));
        }
        let expected_next = p
            .sequence
            .checked_add(1)
            .ok_or_else(|| "previous sequence overflow".to_string())?;
        if sequence != expected_next {
            return Err(format!(
                "non-contiguous snapshot sequence gap: got {sequence}, expected {expected_next} (provide intermediate snapshots to verify chain)"
            ));
        }
        if prev_snapshot_sha256 != p.payload_sha256_hex {
            return Err(format!(
                "broken prev_snapshot_sha256 hash chain: got '{prev_snapshot_sha256}', expected '{}'",
                p.payload_sha256_hex
            ));
        }
    }

    // 4. Verify delegated Ed25519 signature strictly over b"parnote-oracle-v1\x00" || JCS(payload)
    let (payload_jcs, snap_msg) = snapshot_preimage(payload)?;
    verify_ed25519_strict(delegated_pubkey, &snap_msg, snap_sig)?;
    let payload_sha256_hex = hex::encode(Sha256::digest(payload_jcs.as_bytes()));

    Ok(VerifiedSnapshot {
        env: policy.env,
        sequence,
        timestamp,
        expires_at,
        window_start_slot,
        finalized_slot,
        finalized_blockhash: finalized_blockhash.to_string(),
        claims_root_sha256: claims_root_sha256.to_string(),
        registry_sha256: registry_sha256.to_string(),
        prev_snapshot_sha256: prev_snapshot_sha256.to_string(),
        payload_jcs,
        payload_sha256_hex,
        delegated_pubkey_b58: delegated_pubkey.to_string(),
        payload: payload.clone(),
    })
}

fn req_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or non-string field '{key}'"))
}

fn req_i64(obj: &serde_json::Map<String, Value>, key: &str) -> Result<i64, String> {
    obj.get(key)
        .and_then(Value::as_i64)
        .ok_or_else(|| format!("missing or non-i64 field '{key}'"))
}

fn req_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing or non-u64 field '{key}'"))
}

fn validate_sha256_hex(s: &str, field: &str) -> Result<(), String> {
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "field '{field}' must be 64 lowercase hex characters"
        ));
    }
    Ok(())
}
