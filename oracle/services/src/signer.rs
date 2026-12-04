// SPDX-License-Identifier: AGPL-3.0-or-later
//! Isolated `oracle-signer` component.
//!
//! Architecture:
//! - Holds ONLY the short-lived delegated Ed25519 signing key (NEVER the offline root key).
//! - Exposes ZERO inbound network ports.
//! - Refuses any payload with floats, wrong domain/env/genesis, TTL outside `180..=300 s`,
//!   non-monotonic `sequence`, or broken `prev_snapshot_sha256` hash chain.

use ed25519_dalek::{Signer, SigningKey};
use parnote_oracle_verify::{
    jcs::reject_floats,
    snapshot::{
        GENESIS_PREV_SNAPSHOT_SHA256, MAX_SNAPSHOT_TTL_S, MIN_SNAPSHOT_TTL_S, OracleEnv,
        SNAPSHOT_DOMAIN, delegation_preimage, snapshot_preimage,
    },
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Offline root-key helper creating a signed two-tier delegation certificate
/// (`ORACLE_AND_MEMO.md` Section 9.2). Used offline during key rotation / tests.
pub fn issue_delegation_certificate(
    root_sk: &SigningKey,
    delegated_pubkey_b58: &str,
    env: OracleEnv,
    cluster_genesis_hash: &str,
    key_id: &str,
    not_before: i64,
    expires_at: i64,
) -> Result<Value, String> {
    if not_before > expires_at {
        return Err("delegation not_before > expires_at".into());
    }
    let root_pk_b58 = bs58::encode(root_sk.verifying_key().to_bytes()).into_string();
    let payload = json!({
        "cluster_genesis_hash": cluster_genesis_hash,
        "delegated_pubkey": delegated_pubkey_b58,
        "domain": "parnote-oracle-delegation-v1",
        "env": env.as_str(),
        "expires_at": expires_at,
        "key_id": key_id,
        "not_before": not_before,
        "root_pubkey": root_pk_b58,
    });
    let preimage = delegation_preimage(&payload)?;
    let sig = root_sk.sign(&preimage);
    Ok(json!({
        "payload": payload,
        "root_signature": hex::encode(sig.to_bytes()),
    }))
}

/// Isolated signer holding ONLY the delegated online key and monotonic chain state.
pub struct IsolatedOracleSigner {
    delegated_sk: SigningKey,
    delegation_cert: Value,
    env: OracleEnv,
    cluster_genesis_hash: String,
    last_sequence: u64,
    last_payload_sha256: String,
}

impl IsolatedOracleSigner {
    pub fn new(
        delegated_sk: SigningKey,
        delegation_cert: Value,
        env: OracleEnv,
        cluster_genesis_hash: String,
    ) -> Result<Self, String> {
        let del_pk = bs58::encode(delegated_sk.verifying_key().to_bytes()).into_string();
        let cert_pk = delegation_cert
            .get("payload")
            .and_then(|p| p.get("delegated_pubkey"))
            .and_then(Value::as_str)
            .ok_or_else(|| "delegation_cert missing payload.delegated_pubkey".to_string())?;
        if cert_pk != del_pk {
            return Err(
                "delegated_sk does not match delegation_cert.payload.delegated_pubkey".into(),
            );
        }
        Ok(Self {
            delegated_sk,
            delegation_cert,
            env,
            cluster_genesis_hash,
            last_sequence: 0,
            last_payload_sha256: GENESIS_PREV_SNAPSHOT_SHA256.to_string(),
        })
    }

    pub fn next_sequence(&self) -> u64 {
        self.last_sequence + 1
    }

    pub fn prev_snapshot_sha256(&self) -> &str {
        &self.last_payload_sha256
    }

    /// Signs a canonical `parnote-oracle-v1` payload, advancing the monotonic
    /// sequence and hash-chain state.
    pub fn sign_snapshot(&mut self, payload: &Value) -> Result<(String, Value), String> {
        reject_floats(payload)?;
        let obj = payload
            .as_object()
            .ok_or_else(|| "payload must be a JSON object".to_string())?;
        if obj.get("domain").and_then(Value::as_str) != Some(SNAPSHOT_DOMAIN) {
            return Err("invalid snapshot domain".into());
        }
        if obj.get("env").and_then(Value::as_str) != Some(self.env.as_str()) {
            return Err("snapshot env mismatch".into());
        }
        if obj.get("cluster_genesis_hash").and_then(Value::as_str)
            != Some(self.cluster_genesis_hash.as_str())
        {
            return Err("snapshot cluster_genesis_hash mismatch".into());
        }
        let ts = obj
            .get("timestamp")
            .and_then(Value::as_i64)
            .ok_or_else(|| "missing timestamp".to_string())?;
        let exp = obj
            .get("expires_at")
            .and_then(Value::as_i64)
            .ok_or_else(|| "missing expires_at".to_string())?;
        let ttl = exp - ts;
        if !(MIN_SNAPSHOT_TTL_S..=MAX_SNAPSHOT_TTL_S).contains(&ttl) {
            return Err(format!("TTL {ttl}s outside 180..=300s"));
        }
        let seq = obj
            .get("sequence")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing sequence".to_string())?;
        if seq != self.last_sequence + 1 {
            return Err(format!(
                "non-monotonic sequence: got {seq}, expected {}",
                self.last_sequence + 1
            ));
        }
        let prev = obj
            .get("prev_snapshot_sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing prev_snapshot_sha256".to_string())?;
        if prev != self.last_payload_sha256 {
            return Err("prev_snapshot_sha256 mismatch".into());
        }

        let (jcs, preimage) = snapshot_preimage(payload)?;
        let sig = self.delegated_sk.sign(&preimage);
        let payload_sha256 = hex::encode(Sha256::digest(jcs.as_bytes()));

        self.last_sequence = seq;
        self.last_payload_sha256 = payload_sha256.clone();

        let envelope = json!({
            "delegation": self.delegation_cert,
            "payload": payload,
            "signature": hex::encode(sig.to_bytes()),
        });
        Ok((payload_sha256, envelope))
    }
}
