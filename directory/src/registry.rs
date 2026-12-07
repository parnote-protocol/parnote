// SPDX-License-Identifier: AGPL-3.0-or-later
//! Anti-Sybil registry builder, isolated persistent signer, and separate
//! indicative ranking publisher (`MIRROR_AND_REGISTRY.md` Section 5, `DR-01`, `D-05`, `D-06`).
//!
//! Strict guarantees:
//! - Emits `parnote-registry.json` matching frozen `MIRROR_AND_REGISTRY.md` rev 4
//!   with **ZERO added fields** (8 top-level keys, 1 maker key, 10 mirror keys).
//! - Deduplicates makers by **BOTH** `maker_key_b58` AND ALL registrable host keys
//!   across `announcement.endpoints` (preventing multi-endpoint & proxy duplication).
//! - Drops probe-discriminating makers (`weight = 0`) and any maker whose
//!   `announcement.expires_at < now_utc + ttl_s`.
//! - Clamps / enforces `0 < ttl_s <= 3_600 s` (`MAX_FRESHNESS_WINDOW_S`).
//! - Publishes `registry_sha256` and indicative maker ranking in the **separate
//!   signed document** (`parnote-directory-ranking-v1`).
//! - Isolated persistent signer enforces process hardening (`RLIMIT_CORE = 0`,
//!   `PR_SET_DUMPABLE = 0`), strict owner-only (`0400`/`0600`) + `O_NOFOLLOW` key loading, pinned
//!   dev/prod pubkey check, and atomic `0600` `fsync`ed `sequence` persistence.

use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use parnote_sdk_core::{
    mirror::registry::{MAX_NODE_AGE_S, REGISTRY_TAG, canonical_json},
    pins::ProgramPin,
    rpc::host_key,
    solana::{message::verify_strict, pubkey::Pubkey},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::prober::{ProbedMaker, ProbedMirror};

/// Domain tag for the separate signed indicative ranking document.
pub const DIRECTORY_RANKING_DOMAIN: &[u8] = b"parnote-directory-ranking-v1\x00";
/// Recommended re-sign cadence (seconds) keeping every node well inside
/// `MIRROR_AND_REGISTRY.md` Section 5.3's `3,600 s` freshness window.
pub const RECOMMENDED_RESIGN_CADENCE_S: i64 = 600;
/// Hard Section 5.3 node freshness ceiling (`3,600 s`).
pub const MAX_FRESHNESS_WINDOW_S: i64 = MAX_NODE_AGE_S;

/// Compiled-in devnet directory pubkey pin (overridable via `--expected-pubkey`).
pub const PINNED_DEV_DIRECTORY_PUBKEY: &str = "UNPINNED_DEV_DIRECTORY_PUBKEY";
/// Compiled-in mainnet directory pubkey pin (replaced at Phase 5 mainnet ceremony).
pub const PINNED_PROD_DIRECTORY_PUBKEY: &str = "UNPINNED_PHASE5_PROD_DIRECTORY_PUBKEY";

const MAX_KEY_FILE_BYTES: usize = 256;

/// Disables core dumps (`RLIMIT_CORE = 0`) and Linux `PR_SET_DUMPABLE = 0`.
pub fn harden_directory_process() -> Result<(), String> {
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
/// containing a 32-byte hex Ed25519 directory signing key into `Zeroizing`.
pub fn read_directory_key_file_strict(path: &Path) -> Result<SigningKey, String> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("open directory key {} (O_NOFOLLOW): {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("fstat directory key {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "directory key {} is not a regular file",
            path.display()
        ));
    }
    // Owner-readable, no group/world/exec bits: `0400` or `0600` (`G3-F1`).
    let mode = meta.mode() & 0o777;
    if (mode & 0o177) != 0 || (mode & 0o400) == 0 {
        return Err(format!(
            "directory key {} permissions {:04o} not owner-only (0400 or 0600 required)",
            path.display(),
            mode
        ));
    }
    // SAFETY: geteuid() is always safe.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(format!(
            "directory key {} owner uid {} != euid {euid}",
            path.display(),
            meta.uid()
        ));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES));
    let mut chunk = Zeroizing::new([0u8; 128]);
    loop {
        let n = f
            .read(&mut chunk[..])
            .map_err(|e| format!("read directory key {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_KEY_FILE_BYTES {
            return Err("directory key file exceeds size limit".into());
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let text = std::str::from_utf8(raw.as_slice())
        .map_err(|_| "directory key file is not UTF-8".to_string())?;
    let hex_str = Zeroizing::new(text.trim().to_string());
    let decoded = Zeroizing::new(
        hex::decode(hex_str.as_str()).map_err(|e| format!("directory key hex decode: {e}"))?,
    );
    if decoded.len() != 32 {
        return Err(format!(
            "directory key must be 32 bytes, got {}",
            decoded.len()
        ));
    }
    let mut arr = Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&decoded);
    Ok(SigningKey::from_bytes(&arr))
}

/// Atomically writes a `0600` regular file (`O_NOFOLLOW`), `fsync`ing both file
/// and parent directory.
pub fn atomic_write_0600_fsync(path: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .map_err(|e| format!("open temp {}: {e}", tmp.display()))?;
    f.write_all(data)
        .map_err(|e| format!("write temp {}: {e}", tmp.display()))?;
    f.sync_all()
        .map_err(|e| format!("fsync temp {}: {e}", tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod temp {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir_f) = File::open(parent)
    {
        let _ = dir_f.sync_all();
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DirectoryEnv {
    Dev,
    Prod,
}

impl DirectoryEnv {
    pub fn as_str(self) -> &'static str {
        match self {
            DirectoryEnv::Dev => "dev",
            DirectoryEnv::Prod => "prod",
        }
    }

    pub fn pinned_pubkey_str(self) -> &'static str {
        match self {
            DirectoryEnv::Dev => PINNED_DEV_DIRECTORY_PUBKEY,
            DirectoryEnv::Prod => PINNED_PROD_DIRECTORY_PUBKEY,
        }
    }
}

/// Separate ranking entry published outside `parnote-registry.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MakerRankingEntry {
    pub maker_key_b58: String,
    pub host_key: String,
    pub endpoint: String,
    pub bid_e8: u64,
    pub ask_e8: u64,
    pub spread_bps: u64,
    pub weight: u64,
    pub dropped_reason: Option<String>,
}

/// Outputs of one directory build cycle:
/// - `registry_json`: exact frozen rev-4 `parnote-registry.json` (ZERO added fields)
/// - `registry_sha256`: `SHA256(JCS(registry_json))` embedded in `ranking_json`
/// - `ranking_json`: separate signed indicative ranking document
#[derive(Clone, Debug)]
pub struct DirectoryPublishOutput {
    pub sequence: u64,
    pub registry_sha256: String,
    pub registry_json: Value,
    pub ranking_json: Value,
    pub admitted_makers: usize,
    pub admitted_mirrors: usize,
    pub collapsed_sybil_count: usize,
    pub dropped_discriminating_count: usize,
    pub dropped_expiring_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedDirectoryState {
    env: DirectoryEnv,
    pubkey_b58: String,
    last_sequence: u64,
}

/// Isolated directory signer holding separate `dev` or `prod` signing keys,
/// enforcing pinned pubkey check, atomic `0600` `fsync`ed monotonic `sequence`
/// persistence across restarts, and Section 5.3 `3,600 s` freshness (`D-05`, `D-06`).
pub struct IsolatedDirectorySigner {
    env: DirectoryEnv,
    signing_key: SigningKey,
    last_sequence: u64,
    state_path: Option<PathBuf>,
}

impl IsolatedDirectorySigner {
    /// Creates an in-memory directory signer (unit tests).
    pub fn new(env: DirectoryEnv, signing_key: SigningKey) -> Self {
        Self {
            env,
            signing_key,
            last_sequence: 0,
            state_path: None,
        }
    }

    /// Opens a persistent disk-backed isolated directory signer (`D-06`, `M3-P2-01`).
    ///
    /// Verifies `expected_pubkey` (if provided, or compiled-in pin when `None` is
    /// NOT used), persists `last_sequence` in a `0600` `O_NOFOLLOW` `fsync`ed
    /// atomic state file, and refuses missing state unless `allow_genesis_init`.
    pub fn open_persistent(
        env: DirectoryEnv,
        signing_key: SigningKey,
        expected_pubkey: Option<&Pubkey>,
        state_path: PathBuf,
        allow_genesis_init: bool,
    ) -> Result<Self, String> {
        let actual_pk = Pubkey(signing_key.verifying_key().to_bytes());
        if let Some(exp) = expected_pubkey {
            if actual_pk != *exp {
                return Err(format!(
                    "directory signing key pubkey '{}' does not match expected {} pin '{}'",
                    actual_pk.to_base58(),
                    env.as_str(),
                    exp.to_base58()
                ));
            }
        } else {
            let compiled_pin = env.pinned_pubkey_str();
            if compiled_pin.starts_with("UNPINNED_") {
                return Err(format!(
                    "{} directory pubkey pin is unpinned ({compiled_pin}); supply explicit --expected-pubkey",
                    env.as_str()
                ));
            }
            if actual_pk.to_base58() != compiled_pin {
                return Err(format!(
                    "directory signing key '{}' != compiled-in {} pin '{compiled_pin}'",
                    actual_pk.to_base58(),
                    env.as_str()
                ));
            }
        }

        let actual_pk_b58 = actual_pk.to_base58();
        let last_sequence = if state_path.exists() {
            let mut f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&state_path)
                .map_err(|e| format!("open directory state {}: {e}", state_path.display()))?;
            let meta = f
                .metadata()
                .map_err(|e| format!("fstat directory state {}: {e}", state_path.display()))?;
            if !meta.file_type().is_file() || (meta.mode() & 0o777) != 0o600 {
                return Err(format!(
                    "directory state {} must be a mode 0600 regular file",
                    state_path.display()
                ));
            }
            let mut raw = String::new();
            f.read_to_string(&mut raw)
                .map_err(|e| format!("read directory state {}: {e}", state_path.display()))?;
            let st: PersistedDirectoryState = serde_json::from_str(&raw)
                .map_err(|e| format!("parse directory state {}: {e}", state_path.display()))?;
            if st.env != env {
                return Err(format!(
                    "directory state env '{}' != requested '{}'",
                    st.env.as_str(),
                    env.as_str()
                ));
            }
            if st.pubkey_b58 != actual_pk_b58 {
                return Err(format!(
                    "directory state pubkey '{}' != signing key '{actual_pk_b58}'",
                    st.pubkey_b58
                ));
            }
            st.last_sequence
        } else if allow_genesis_init {
            0
        } else {
            return Err(format!(
                "directory state {} missing and --init-genesis not authorized",
                state_path.display()
            ));
        };

        Ok(Self {
            env,
            signing_key,
            last_sequence,
            state_path: Some(state_path),
        })
    }

    pub fn pubkey(&self) -> Pubkey {
        Pubkey(self.signing_key.verifying_key().to_bytes())
    }

    pub fn env(&self) -> DirectoryEnv {
        self.env
    }

    pub fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Builds and signs BOTH the frozen rev-4 `parnote-registry.json` (ZERO
    /// added fields) and the separate signed `parnote-directory-ranking.json`
    /// carrying `registry_sha256` (`D-05`, `D-06`, `DR-01`).
    #[allow(clippy::too_many_arguments)]
    pub fn build_and_sign(
        &mut self,
        probed_makers: &[ProbedMaker],
        probed_mirrors: &[ProbedMirror],
        pinned_programs: &[(String, ProgramPin)],
        external_adapters_enabled: bool,
        now_utc: i64,
        ttl_s: i64,
    ) -> Result<DirectoryPublishOutput, String> {
        if ttl_s <= 0 || ttl_s > MAX_FRESHNESS_WINDOW_S {
            return Err(format!(
                "registry ttl_s {ttl_s}s must be within 1..={MAX_FRESHNESS_WINDOW_S}s"
            ));
        }
        let expires_at = now_utc
            .checked_add(ttl_s)
            .ok_or_else(|| "registry expires_at overflow".to_string())?;

        // Section 5.3 re-sign freshness window check: drop any mirror older than 3,600 s.
        let mut seen_mirror_ops = BTreeSet::new();
        let mut seen_mirror_hosts = BTreeSet::new();
        let mut mirrors_json = Vec::new();
        for m in probed_mirrors {
            let age = now_utc.saturating_sub(m.checked_at);
            if !(0..=MAX_FRESHNESS_WINDOW_S).contains(&age) {
                continue;
            }
            let Ok(hk) = host_key(&m.url) else {
                continue;
            };
            if seen_mirror_ops.contains(&m.operator_id) || seen_mirror_hosts.contains(&hk) {
                continue;
            }
            seen_mirror_ops.insert(m.operator_id.clone());
            seen_mirror_hosts.insert(hk);
            // Exact 10 frozen mirror keys (MIRROR_AND_REGISTRY.md Section 5.1)
            mirrors_json.push(json!({
                "id": m.id,
                "operator_id": m.operator_id,
                "kind": m.kind,
                "url": m.url,
                "capabilities": m.capabilities,
                "rps_avg_60s": m.rps_avg_60s,
                "rps_cap": m.rps_cap,
                "budget_remaining_pct": m.budget_remaining_pct.min(100),
                "latency_ms": m.latency_ms,
                "checked_at": m.checked_at,
            }));
        }

        // Anti-Sybil dual deduplication (BOTH maker_key_b58 AND ALL announcement endpoint host_keys)
        // + probe-discrimination drop + expiring-announcement drop (`D-03`, `D-05`, `DR-01`)
        let mut healthy_candidates: Vec<&ProbedMaker> = Vec::new();
        let mut dropped_discriminating_count = 0usize;
        let mut dropped_expiring_count = 0usize;
        let mut ranking_entries = Vec::new();

        for pm in probed_makers {
            if pm.probe_discriminating || !pm.healthy {
                dropped_discriminating_count += 1;
                ranking_entries.push(MakerRankingEntry {
                    maker_key_b58: pm.maker_key_b58.clone(),
                    host_key: pm.host_key.clone(),
                    endpoint: pm.endpoint.clone(),
                    bid_e8: pm.bid_e8,
                    ask_e8: pm.ask_e8,
                    spread_bps: pm.spread_bps,
                    weight: 0,
                    dropped_reason: pm
                        .reject_reason
                        .clone()
                        .or_else(|| Some("unhealthy".into())),
                });
                continue;
            }
            if pm.announcement_expires_at < expires_at {
                dropped_expiring_count += 1;
                ranking_entries.push(MakerRankingEntry {
                    maker_key_b58: pm.maker_key_b58.clone(),
                    host_key: pm.host_key.clone(),
                    endpoint: pm.endpoint.clone(),
                    bid_e8: pm.bid_e8,
                    ask_e8: pm.ask_e8,
                    spread_bps: pm.spread_bps,
                    weight: 0,
                    dropped_reason: Some(format!(
                        "announcement expires at {} before registry expires_at {expires_at}",
                        pm.announcement_expires_at
                    )),
                });
                continue;
            }
            healthy_candidates.push(pm);
        }

        // Deterministic priority: tightest spread, then lowest maker_key, then endpoint.
        healthy_candidates.sort_by(|a, b| {
            (a.spread_bps, a.maker_key_b58.as_str(), a.endpoint.as_str()).cmp(&(
                b.spread_bps,
                b.maker_key_b58.as_str(),
                b.endpoint.as_str(),
            ))
        });

        let mut admitted_maker_keys: BTreeSet<String> = BTreeSet::new();
        let mut admitted_host_keys: BTreeSet<String> = BTreeSet::new();
        let mut makers_json = Vec::new();
        let mut collapsed_sybil_count = 0usize;

        for cand in healthy_candidates {
            let mut cand_hks: BTreeSet<String> =
                cand.all_endpoint_host_keys.iter().cloned().collect();
            cand_hks.insert(cand.host_key.clone());

            let dup_key = admitted_maker_keys.contains(&cand.maker_key_b58);
            let dup_host = cand_hks.iter().any(|hk| admitted_host_keys.contains(hk));
            if dup_key || dup_host {
                collapsed_sybil_count += 1;
                continue;
            }
            admitted_maker_keys.insert(cand.maker_key_b58.clone());
            admitted_host_keys.extend(cand_hks);

            // Exact 1 frozen maker key: `"announcement"` (base64 of signed MakerAnnouncementV1)
            makers_json.push(json!({
                "announcement": base64::engine::general_purpose::STANDARD.encode(&cand.raw_announcement),
            }));

            let weight = 10_000u64 / (100u64 + cand.spread_bps);
            ranking_entries.push(MakerRankingEntry {
                maker_key_b58: cand.maker_key_b58.clone(),
                host_key: cand.host_key.clone(),
                endpoint: cand.endpoint.clone(),
                bid_e8: cand.bid_e8,
                ask_e8: cand.ask_e8,
                spread_bps: cand.spread_bps,
                weight: weight.max(1),
                dropped_reason: None,
            });
        }

        ranking_entries.sort_by(|a, b| {
            b.weight
                .cmp(&a.weight)
                .then_with(|| a.maker_key_b58.cmp(&b.maker_key_b58))
        });

        let mut pinned_obj = Map::new();
        for (name, pin) in pinned_programs {
            pinned_obj.insert(
                name.clone(),
                json!({
                    "program_id": pin.program_id.to_base58(),
                    "elf_len": pin.elf_len,
                    "elf_sha256": hex::encode(pin.elf_sha256),
                }),
            );
        }

        let seq = self
            .last_sequence
            .checked_add(1)
            .ok_or_else(|| "directory sequence overflow".to_string())?;

        // Build EXACT frozen rev-4 parnote-registry.json body (7 body keys + 1 signature = 8 total, ZERO added fields!)
        let mut reg_body = Map::new();
        reg_body.insert("version".into(), json!(1u64));
        reg_body.insert("sequence".into(), json!(seq));
        reg_body.insert("expires_at".into(), json!(expires_at));
        reg_body.insert("pinned".into(), Value::Object(pinned_obj));
        reg_body.insert("makers".into(), Value::Array(makers_json.clone()));
        reg_body.insert("mirrors".into(), Value::Array(mirrors_json.clone()));
        reg_body.insert(
            "external_adapters_enabled".into(),
            json!(external_adapters_enabled),
        );

        let reg_jcs = canonical_json(&Value::Object(reg_body.clone()))
            .map_err(|e| format!("registry JCS error: {e}"))?;
        let mut reg_preimage = REGISTRY_TAG.to_vec();
        reg_preimage.extend_from_slice(reg_jcs.as_bytes());
        let reg_sig = self.signing_key.sign(&reg_preimage);
        reg_body.insert("signature".into(), json!(hex::encode(reg_sig.to_bytes())));
        let registry_json = Value::Object(reg_body);

        // Compute registry_sha256 over the full signed rev-4 JCS for binding in ranking doc!
        let full_reg_jcs = canonical_json(&registry_json)
            .map_err(|e| format!("signed registry JCS error: {e}"))?;
        let registry_sha256 = hex::encode(Sha256::digest(full_reg_jcs.as_bytes()));

        // Build separate signed indicative ranking document (never merged into parnote-registry.json!)
        let ranking_payload = json!({
            "domain": "parnote-directory-ranking-v1",
            "env": self.env.as_str(),
            "sequence": seq,
            "registry_sha256": registry_sha256,
            "generated_at": now_utc,
            "expires_at": expires_at,
            "recommended_resign_cadence_s": RECOMMENDED_RESIGN_CADENCE_S,
            "max_freshness_window_s": MAX_FRESHNESS_WINDOW_S,
            "collapsed_sybil_count": collapsed_sybil_count,
            "dropped_discriminating_count": dropped_discriminating_count,
            "dropped_expiring_count": dropped_expiring_count,
            "entries": ranking_entries,
        });
        let rank_jcs =
            canonical_json(&ranking_payload).map_err(|e| format!("ranking JCS error: {e}"))?;
        let mut rank_preimage = DIRECTORY_RANKING_DOMAIN.to_vec();
        rank_preimage.extend_from_slice(rank_jcs.as_bytes());
        let rank_sig = self.signing_key.sign(&rank_preimage);
        let ranking_json = json!({
            "payload": ranking_payload,
            "signature": hex::encode(rank_sig.to_bytes()),
        });

        // Persist updated monotonic sequence atomically BEFORE returning signatures!
        if let Some(ref state_path) = self.state_path {
            let st = PersistedDirectoryState {
                env: self.env,
                pubkey_b58: self.pubkey().to_base58(),
                last_sequence: seq,
            };
            let bytes = serde_json::to_vec_pretty(&st)
                .map_err(|e| format!("serialize directory state: {e}"))?;
            atomic_write_0600_fsync(state_path, &bytes)?;
        }
        self.last_sequence = seq;

        Ok(DirectoryPublishOutput {
            sequence: seq,
            registry_sha256,
            registry_json,
            ranking_json,
            admitted_makers: makers_json.len(),
            admitted_mirrors: mirrors_json.len(),
            collapsed_sybil_count,
            dropped_discriminating_count,
            dropped_expiring_count,
        })
    }
}

/// Verifies a signed `parnote-directory-ranking-v1` document strictly against
/// `signer_pubkey`, enforcing domain, schema, bounds, and strict RFC 8032 Ed25519
/// verification over `DIRECTORY_RANKING_DOMAIN || JCS(payload)`.
pub fn verify_ranking_document(doc: &Value, signer_pubkey: &Pubkey) -> Result<(), String> {
    let payload = doc
        .get("payload")
        .ok_or_else(|| "ranking doc missing payload".to_string())?;
    let pay_obj = payload
        .as_object()
        .ok_or_else(|| "ranking doc payload must be JSON object".to_string())?;
    let sig_hex = doc
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| "ranking doc missing signature".to_string())?;
    let jcs = canonical_json(payload).map_err(|e| format!("ranking JCS: {e}"))?;
    let mut preimage = DIRECTORY_RANKING_DOMAIN.to_vec();
    preimage.extend_from_slice(jcs.as_bytes());
    let sig_vec = hex::decode(sig_hex).map_err(|e| format!("ranking sig hex: {e}"))?;
    let sig: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| "ranking signature must be 64 bytes".to_string())?;
    if !verify_strict(signer_pubkey, &preimage, &sig) {
        return Err("ranking document strict Ed25519 verification failed".into());
    }

    if pay_obj.get("domain").and_then(Value::as_str) != Some("parnote-directory-ranking-v1") {
        return Err("ranking doc invalid domain".into());
    }
    let env = pay_obj
        .get("env")
        .and_then(Value::as_str)
        .ok_or_else(|| "ranking doc missing env".to_string())?;
    if env != "dev" && env != "prod" {
        return Err(format!("ranking doc invalid env '{env}'"));
    }
    let seq = pay_obj
        .get("sequence")
        .and_then(Value::as_u64)
        .ok_or_else(|| "ranking doc missing sequence".to_string())?;
    if seq == 0 {
        return Err("ranking doc sequence must be >= 1".into());
    }
    let reg_sha = pay_obj
        .get("registry_sha256")
        .and_then(Value::as_str)
        .ok_or_else(|| "ranking doc missing registry_sha256".to_string())?;
    if reg_sha.len() != 64
        || !reg_sha
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("ranking doc registry_sha256 must be 64 lowercase hex chars".into());
    }
    let generated_at = pay_obj
        .get("generated_at")
        .and_then(Value::as_i64)
        .ok_or_else(|| "ranking doc missing generated_at".to_string())?;
    let expires_at = pay_obj
        .get("expires_at")
        .and_then(Value::as_i64)
        .ok_or_else(|| "ranking doc missing expires_at".to_string())?;
    let ttl = expires_at
        .checked_sub(generated_at)
        .ok_or_else(|| "ranking doc TTL overflow".to_string())?;
    if ttl <= 0 || ttl > MAX_FRESHNESS_WINDOW_S {
        return Err(format!(
            "ranking doc TTL {ttl}s outside 1..={MAX_FRESHNESS_WINDOW_S}s"
        ));
    }
    if !pay_obj.get("entries").is_some_and(Value::is_array) {
        return Err("ranking doc missing entries array".into());
    }
    Ok(())
}

/// Full policy verification for a signed `parnote-directory-ranking-v1` document,
/// binding `env`, `registry_sha256`, expiry, and future-timestamp skew (`<= 60 s`).
pub fn verify_ranking_document_strict(
    doc: &Value,
    signer_pubkey: &Pubkey,
    expected_env: DirectoryEnv,
    expected_registry_sha256: &str,
    now_utc: i64,
) -> Result<(), String> {
    verify_ranking_document(doc, signer_pubkey)?;
    let pay_obj = doc["payload"].as_object().expect("validated object");
    let env = pay_obj["env"].as_str().expect("validated env");
    if env != expected_env.as_str() {
        return Err(format!(
            "ranking doc env '{env}' != expected '{}'",
            expected_env.as_str()
        ));
    }
    let reg_sha = pay_obj["registry_sha256"].as_str().expect("validated sha");
    if reg_sha != expected_registry_sha256 {
        return Err(format!(
            "ranking doc registry_sha256 '{reg_sha}' != expected '{expected_registry_sha256}'"
        ));
    }
    let generated_at = pay_obj["generated_at"].as_i64().expect("validated i64");
    if generated_at > now_utc.saturating_add(60) {
        return Err(format!(
            "ranking doc generated_at {generated_at} exceeds future skew bound"
        ));
    }
    let expires_at = pay_obj["expires_at"].as_i64().expect("validated i64");
    if now_utc >= expires_at {
        return Err(format!("ranking doc expired ({now_utc} >= {expires_at})"));
    }
    Ok(())
}

#[cfg(test)]
mod key_mode_tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::read_directory_key_file_strict;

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
            let res = read_directory_key_file_strict(&key);
            assert_eq!(res.is_ok(), ok, "mode {mode:04o}: {:?}", res.err());
        }
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("chmod");
        let _ = fs::remove_dir_all(&dir);
    }
}
