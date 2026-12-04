// SPDX-License-Identifier: AGPL-3.0-or-later
//! Isolated stateful hardened `oracle-signer` component (`O-03`, `O-12`, `M3-P1-03`).
//!
//! Architecture & hardening:
//! - Holds ONLY the short-lived delegated Ed25519 signing key (NEVER the offline root key).
//! - Exposes ZERO inbound network ports.
//! - Enforces `RLIMIT_CORE = 0`, Linux `PR_SET_DUMPABLE = 0`, strict owner-only (`0400`/`0600`) + `O_NOFOLLOW`
//!   regular-file key loading into `Zeroizing` buffers.
//! - Persists `(last_sequence, last_payload_sha256)` per `key_id` in a `0600`
//!   `O_NOFOLLOW` `fsync`ed atomic state file across restarts (refusing missing
//!   state for non-genesis `sequence > 1` and preventing `sequence == 1` equivocation).
//! - Validates delegation validity window, `env`, `cluster_genesis_hash`,
//!   `|timestamp - now_utc| <= 30`, and checked TTL `180..=300 s`.

use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::{Signer, SigningKey};
use parnote_oracle_verify::{
    jcs::reject_floats,
    snapshot::{
        DELEGATION_DOMAIN, GENESIS_PREV_SNAPSHOT_SHA256, MAX_SNAPSHOT_TTL_S, MIN_SNAPSHOT_TTL_S,
        OracleEnv, SNAPSHOT_DOMAIN, delegation_preimage, snapshot_preimage,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::adapters::atomic_write_0600_fsync;

/// Maximum permitted clock skew between payload `timestamp` and signer wall clock (`O-12`).
pub const MAX_SIGNER_TIMESTAMP_SKEW_S: i64 = 30;
const MAX_KEY_FILE_BYTES: usize = 256;

/// Disables core dumps (`RLIMIT_CORE = 0`) and Linux `PR_SET_DUMPABLE = 0` (`O-12`).
pub fn harden_signer_process() -> Result<(), String> {
    let lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid stack-allocated rlimit struct.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) } != 0 {
        return Err("setrlimit(RLIMIT_CORE, 0) failed".into());
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE with arg 0 takes no pointers.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err("prctl(PR_SET_DUMPABLE, 0) failed".into());
        }
    }
    Ok(())
}

/// Strictly opens and reads an owner-only (`0400` or `0600`) regular file (`O_NOFOLLOW`)
/// containing a 32-byte hex Ed25519 delegated signing key (`O-12`).
pub fn read_delegated_key_file_strict(path: &Path) -> Result<SigningKey, String> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open delegated key {} (O_NOFOLLOW): {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("fstat delegated key {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "delegated key {} is not a regular file",
            path.display()
        ));
    }
    // Owner-readable, no group/world/exec bits: `0400` or `0600` (`G3-F1`).
    let mode = meta.mode() & 0o777;
    if (mode & 0o177) != 0 || (mode & 0o400) == 0 {
        return Err(format!(
            "delegated key {} permissions {:04o} not owner-only (0400 or 0600 required)",
            path.display(),
            mode
        ));
    }
    // SAFETY: geteuid() is always safe.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(format!(
            "delegated key {} owner uid {} != euid {euid}",
            path.display(),
            meta.uid()
        ));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES));
    let mut chunk = Zeroizing::new([0u8; 128]);
    loop {
        let n = f
            .read(&mut chunk[..])
            .map_err(|e| format!("read delegated key {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_KEY_FILE_BYTES {
            return Err("delegated key file exceeds size limit".into());
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let text = std::str::from_utf8(raw.as_slice())
        .map_err(|_| "delegated key file is not UTF-8".to_string())?;
    let hex_str = Zeroizing::new(text.trim().to_string());
    let decoded = Zeroizing::new(
        hex::decode(hex_str.as_str()).map_err(|e| format!("delegated key hex decode: {e}"))?,
    );
    if decoded.len() != 32 {
        return Err(format!(
            "delegated key must be 32 bytes, got {}",
            decoded.len()
        ));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&decoded);
    Ok(SigningKey::from_bytes(&arr))
}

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
        "domain": DELEGATION_DOMAIN,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedKeyChain {
    last_sequence: u64,
    last_payload_sha256: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct SignerStateFile {
    /// Global monotonic chain state per `"{env}:{cluster_genesis_hash}"` across
    /// delegated `key_id` rotations (`N-O2`).
    #[serde(default)]
    by_cluster: BTreeMap<String, PersistedKeyChain>,
    /// Per-`key_id` audit trail (backward compatible with existing state files).
    #[serde(default)]
    by_key_id: BTreeMap<String, PersistedKeyChain>,
}

fn cluster_state_key(env: OracleEnv, cluster_genesis_hash: &str) -> String {
    format!("{}:{cluster_genesis_hash}", env.as_str())
}

/// Isolated signer holding ONLY the delegated online key and disk-persisted
/// monotonic chain state keyed by `key_id` (`O-03`, `O-12`).
pub struct IsolatedOracleSigner {
    delegated_sk: SigningKey,
    delegation_cert: Value,
    key_id: String,
    del_not_before: i64,
    del_expires_at: i64,
    env: OracleEnv,
    cluster_genesis_hash: String,
    last_sequence: u64,
    last_payload_sha256: String,
    state_path: Option<PathBuf>,
    state_initialized_on_disk: bool,
    all_keys_state: SignerStateFile,
}

impl IsolatedOracleSigner {
    fn validate_cert(
        delegated_sk: &SigningKey,
        delegation_cert: &Value,
        env: OracleEnv,
        cluster_genesis_hash: &str,
    ) -> Result<(String, i64, i64), String> {
        let del_pk = bs58::encode(delegated_sk.verifying_key().to_bytes()).into_string();
        let payload = delegation_cert
            .get("payload")
            .and_then(Value::as_object)
            .ok_or_else(|| "delegation_cert missing payload object".to_string())?;
        if payload.get("domain").and_then(Value::as_str) != Some(DELEGATION_DOMAIN) {
            return Err("delegation_cert invalid domain".into());
        }
        if payload.get("env").and_then(Value::as_str) != Some(env.as_str()) {
            return Err("delegation_cert env mismatch".into());
        }
        if payload.get("cluster_genesis_hash").and_then(Value::as_str) != Some(cluster_genesis_hash)
        {
            return Err("delegation_cert cluster_genesis_hash mismatch".into());
        }
        let cert_pk = payload
            .get("delegated_pubkey")
            .and_then(Value::as_str)
            .ok_or_else(|| "delegation_cert missing payload.delegated_pubkey".to_string())?;
        if cert_pk != del_pk {
            return Err(
                "delegated_sk does not match delegation_cert.payload.delegated_pubkey".into(),
            );
        }
        let key_id = payload
            .get("key_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "delegation_cert missing payload.key_id".to_string())?
            .to_string();
        let not_before = payload
            .get("not_before")
            .and_then(Value::as_i64)
            .ok_or_else(|| "delegation_cert missing payload.not_before".to_string())?;
        let expires_at = payload
            .get("expires_at")
            .and_then(Value::as_i64)
            .ok_or_else(|| "delegation_cert missing payload.expires_at".to_string())?;
        if not_before > expires_at {
            return Err("delegation_cert not_before > expires_at".into());
        }
        Ok((key_id, not_before, expires_at))
    }

    /// Creates an in-memory isolated signer (for unit/integration tests).
    pub fn new(
        delegated_sk: SigningKey,
        delegation_cert: Value,
        env: OracleEnv,
        cluster_genesis_hash: String,
    ) -> Result<Self, String> {
        let (key_id, del_not_before, del_expires_at) =
            Self::validate_cert(&delegated_sk, &delegation_cert, env, &cluster_genesis_hash)?;
        Ok(Self {
            delegated_sk,
            delegation_cert,
            key_id,
            del_not_before,
            del_expires_at,
            env,
            cluster_genesis_hash,
            last_sequence: 0,
            last_payload_sha256: GENESIS_PREV_SNAPSHOT_SHA256.to_string(),
            state_path: None,
            state_initialized_on_disk: true,
            all_keys_state: SignerStateFile::default(),
        })
    }

    /// Opens a persistent disk-backed isolated signer (`O-03`, `O-12`).
    ///
    /// Persists `(last_sequence, last_payload_sha256)` per `key_id` in a `0600`
    /// `O_NOFOLLOW` `fsync`ed atomic state file. When `state_path` does not yet
    /// exist, ONLY `sequence == 1` with `GENESIS_PREV_SNAPSHOT_SHA256` (when
    /// `allow_genesis_init == true`) is allowed, and state is immediately persisted
    /// so restarting never allows `sequence == 1` equivocation.
    pub fn open_persistent(
        delegated_sk: SigningKey,
        delegation_cert: Value,
        env: OracleEnv,
        cluster_genesis_hash: String,
        state_path: PathBuf,
        allow_genesis_init: bool,
    ) -> Result<Self, String> {
        let (key_id, del_not_before, del_expires_at) =
            Self::validate_cert(&delegated_sk, &delegation_cert, env, &cluster_genesis_hash)?;

        let (all_keys_state, state_initialized_on_disk) = if state_path.exists() {
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&state_path)
                .map_err(|e| format!("open signer state {}: {e}", state_path.display()))?;
            let meta = f
                .metadata()
                .map_err(|e| format!("fstat signer state {}: {e}", state_path.display()))?;
            if !meta.file_type().is_file() || (meta.mode() & 0o777) != 0o600 {
                return Err(format!(
                    "signer state {} must be a mode 0600 regular file",
                    state_path.display()
                ));
            }
            let mut raw = String::new();
            f.read_to_string(&mut raw)
                .map_err(|e| format!("read signer state {}: {e}", state_path.display()))?;
            let parsed: SignerStateFile = serde_json::from_str(&raw)
                .map_err(|e| format!("parse signer state {}: {e}", state_path.display()))?;
            (parsed, true)
        } else if allow_genesis_init {
            (SignerStateFile::default(), false)
        } else {
            return Err(format!(
                "signer state file {} missing and genesis initialization not authorized",
                state_path.display()
            ));
        };

        let ckey = cluster_state_key(env, &cluster_genesis_hash);
        let best_entry = match (
            all_keys_state.by_cluster.get(&ckey),
            all_keys_state.by_key_id.get(&key_id),
        ) {
            (Some(c), Some(k)) => {
                if c.last_sequence >= k.last_sequence {
                    Some(c)
                } else {
                    Some(k)
                }
            }
            (Some(c), None) => Some(c),
            (None, Some(k)) => Some(k),
            (None, None) => None,
        };
        let (last_sequence, last_payload_sha256) = match best_entry {
            Some(entry) => (entry.last_sequence, entry.last_payload_sha256.clone()),
            None => (0, GENESIS_PREV_SNAPSHOT_SHA256.to_string()),
        };

        Ok(Self {
            delegated_sk,
            delegation_cert,
            key_id,
            del_not_before,
            del_expires_at,
            env,
            cluster_genesis_hash,
            last_sequence,
            last_payload_sha256,
            state_path: Some(state_path),
            state_initialized_on_disk,
            all_keys_state,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn next_sequence(&self) -> u64 {
        self.last_sequence.saturating_add(1)
    }

    pub fn prev_snapshot_sha256(&self) -> &str {
        &self.last_payload_sha256
    }

    /// Signs a canonical `parnote-oracle-v1` payload enforcing wall-clock
    /// freshness `|timestamp - now_utc| <= 30`, delegation validity window,
    /// checked TTL `180..=300 s`, contiguous monotonic `sequence`, exact
    /// `prev_snapshot_sha256` chaining, and atomic `fsync`ed state persistence
    /// BEFORE returning the signed envelope (`O-03`, `O-12`).
    pub fn sign_snapshot_at(
        &mut self,
        payload: &Value,
        now_utc: i64,
    ) -> Result<(String, Value), String> {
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
        // O-12: Checked subtraction (no overflow panic/wrap)!
        let ttl = exp
            .checked_sub(ts)
            .ok_or_else(|| "expires_at - timestamp overflow".to_string())?;
        if !(MIN_SNAPSHOT_TTL_S..=MAX_SNAPSHOT_TTL_S).contains(&ttl) {
            return Err(format!("TTL {ttl}s outside 180..=300s"));
        }
        // O-12: Enforce |timestamp - now_utc| <= 30s!
        let skew = ts
            .checked_sub(now_utc)
            .map(|d| d.saturating_abs())
            .unwrap_or(i64::MAX);
        if skew > MAX_SIGNER_TIMESTAMP_SKEW_S {
            return Err(format!(
                "snapshot timestamp {ts} differs from signer clock {now_utc} by {skew}s (> {MAX_SIGNER_TIMESTAMP_SKEW_S}s)"
            ));
        }
        // O-12: Enforce delegation validity window!
        if ts < self.del_not_before || ts > self.del_expires_at {
            return Err(format!(
                "snapshot timestamp {ts} outside delegation validity [{}, {}]",
                self.del_not_before, self.del_expires_at
            ));
        }

        let seq = obj
            .get("sequence")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing sequence".to_string())?;
        let expected_seq = self
            .last_sequence
            .checked_add(1)
            .ok_or_else(|| "sequence overflow".to_string())?;
        if seq != expected_seq {
            return Err(format!(
                "non-monotonic sequence: got {seq}, expected {expected_seq}"
            ));
        }
        if !self.state_initialized_on_disk && seq != 1 {
            return Err(format!(
                "refusing non-genesis sequence {seq} without persisted signer state"
            ));
        }
        let prev = obj
            .get("prev_snapshot_sha256")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing prev_snapshot_sha256".to_string())?;
        if prev != self.last_payload_sha256 {
            return Err(format!(
                "prev_snapshot_sha256 mismatch: got '{prev}', expected '{}'",
                self.last_payload_sha256
            ));
        }

        let (jcs, preimage) = snapshot_preimage(payload)?;
        let sig = self.delegated_sk.sign(&preimage);
        let payload_sha256 = hex::encode(Sha256::digest(jcs.as_bytes()));

        // O-03 & N-O2: Persist global monotonic chain state per (env, genesis) AND per key_id
        // atomically BEFORE emitting signature so key rotations continue sequence monotonically!
        if let Some(ref state_path) = self.state_path {
            let mut next_state = self.all_keys_state.clone();
            let entry = PersistedKeyChain {
                last_sequence: seq,
                last_payload_sha256: payload_sha256.clone(),
            };
            next_state.by_cluster.insert(
                cluster_state_key(self.env, &self.cluster_genesis_hash),
                entry.clone(),
            );
            next_state.by_key_id.insert(self.key_id.clone(), entry);
            let bytes = serde_json::to_vec_pretty(&next_state)
                .map_err(|e| format!("serialize signer state: {e}"))?;
            atomic_write_0600_fsync(state_path, &bytes)?;
            self.all_keys_state = next_state;
            self.state_initialized_on_disk = true;
        }

        self.last_sequence = seq;
        self.last_payload_sha256 = payload_sha256.clone();

        let envelope = json!({
            "delegation": self.delegation_cert,
            "payload": payload,
            "signature": hex::encode(sig.to_bytes()),
        });
        Ok((payload_sha256, envelope))
    }

    /// Convenience wrapper using payload's own timestamp when tests construct
    /// synthetic historical timestamps; production binaries MUST use
    /// [`Self::sign_snapshot_at`] with [`current_utc_seconds`].
    pub fn sign_snapshot(&mut self, payload: &Value) -> Result<(String, Value), String> {
        let ts = payload
            .get("timestamp")
            .and_then(Value::as_i64)
            .ok_or_else(|| "missing timestamp".to_string())?;
        self.sign_snapshot_at(payload, ts)
    }
}

/// Returns current wall-clock UTC epoch seconds.
pub fn current_utc_seconds() -> Result<i64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .map_err(|e| format!("system clock before UNIX_EPOCH: {e}"))
}

#[cfg(test)]
mod key_mode_tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::read_delegated_key_file_strict;

    #[test]
    fn key_file_accepts_0400_and_0600_rejects_group_world_exec() {
        let dir = std::env::temp_dir().join(format!("parnote-keymode-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        let key = dir.join("k");
        fs::write(&key, hex::encode([0x42u8; 32])).expect("write");
        for (mode, ok) in [
            (0o400, true),
            (0o600, true),
            (0o644, false),
            (0o640, false),
            (0o604, false),
            (0o700, false),
            (0o500, false),
            (0o200, false),
        ] {
            fs::set_permissions(&key, fs::Permissions::from_mode(mode)).expect("chmod");
            let res = read_delegated_key_file_strict(&key);
            assert_eq!(res.is_ok(), ok, "mode {mode:04o}: {:?}", res.err());
        }
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("chmod");
        let _ = fs::remove_dir_all(&dir);
    }
}
