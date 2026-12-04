// SPDX-License-Identifier: AGPL-3.0-or-later
//! Live oracle collector/orchestrator pipeline (`O-02`, `M3-P1-03`):
//!
//! Wires `>= 2` distinct-host standard Solana JSON-RPC endpoints ->
//! `AdapterMonitor` (`Program`/`ProgramData` checks + persistent quarantine) ->
//! `fetch_adapter_transactions` + `index_window_with_assets` (raw Solana
//! `getTransaction` binary `SwapTermsV3` + PDA + signer + last-ix memo decode) ->
//! `build_snapshot_payload` -> `IsolatedOracleSigner` -> atomic output file.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
    time::Duration,
};

use base64::Engine as _;
use parnote_oracle_verify::{
    replay::{
        DEFAULT_INIT_LOOKBACK_SLOTS, RpcSignatureInfo, StandardSolanaRpc,
        fetch_adapter_program_data, fetch_adapter_transactions,
    },
    snapshot::OracleEnv,
    solana_tx::host_key,
};
use serde_json::{Value, json};

use crate::{
    adapters::{AdapterHealth, AdapterMonitor, CuratedAdaptersFile, atomic_write_0600_fsync},
    aggregator::{SnapshotBuildInput, SolUsdInput, build_snapshot_payload},
    indexer::{FinalizedTx, index_window_with_assets},
    signer::{IsolatedOracleSigner, current_utc_seconds},
};

const MAX_RPC_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// Standard Solana JSON-RPC HTTP client for `oracle-collector`.
pub struct LiveSolanaRpc {
    url: String,
    agent: ureq::Agent,
}

impl LiveSolanaRpc {
    pub fn new(url: String) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(10))
            .timeout_read(Duration::from_secs(30))
            .timeout(Duration::from_secs(45))
            .build();
        Self { url, agent }
    }

    fn rpc_call(&self, method: &str, params: Value) -> Result<Value, String> {
        let resp = self
            .agent
            .post(&self.url)
            .set("content-type", "application/json")
            .send_json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            }))
            .map_err(|e| format!("RPC {} {method} error: {e}", self.url))?;
        let mut buf = Vec::new();
        resp.into_reader()
            .take(MAX_RPC_BODY_BYTES)
            .read_to_end(&mut buf)
            .map_err(|e| format!("RPC {} {method} read: {e}", self.url))?;
        let v: Value = serde_json::from_slice(&buf)
            .map_err(|e| format!("RPC {} {method} json: {e}", self.url))?;
        if let Some(err) = v.get("error")
            && !err.is_null()
        {
            return Err(format!("RPC {} {method} error: {err}", self.url));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    /// Queries the current finalized slot from this RPC (`getSlot`).
    pub fn get_finalized_slot(&self) -> Result<u64, String> {
        self.rpc_call("getSlot", json!([{ "commitment": "finalized" }]))?
            .as_u64()
            .ok_or_else(|| format!("RPC {} getSlot missing u64", self.url))
    }
}

impl StandardSolanaRpc for LiveSolanaRpc {
    fn endpoint_url(&self) -> &str {
        &self.url
    }

    fn get_genesis_hash(&self) -> Result<String, String> {
        self.rpc_call("getGenesisHash", json!([]))?
            .as_str()
            .map(ToString::to_string)
            .ok_or_else(|| format!("RPC {} getGenesisHash missing string", self.url))
    }

    fn get_blockhash_at_slot(&self, slot: u64) -> Result<String, String> {
        let res = self.rpc_call(
            "getBlock",
            json!([slot, {
                "commitment": "finalized",
                "encoding": "json",
                "transactionDetails": "none",
                "rewards": false,
                "maxSupportedTransactionVersion": 0,
            }]),
        )?;
        res.get("blockhash")
            .and_then(Value::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| format!("RPC {} getBlock({slot}) missing blockhash", self.url))
    }

    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String> {
        let res = self.rpc_call(
            "getAccountInfo",
            json!([pubkey_b58, { "commitment": "finalized", "encoding": "base64" }]),
        )?;
        let Some(val) = res.get("value").filter(|v| !v.is_null()) else {
            return Ok(None);
        };
        let owner = val
            .get("owner")
            .and_then(Value::as_str)
            .ok_or_else(|| "getAccountInfo missing owner".to_string())?
            .to_string();
        let data_b64 = val
            .get("data")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .ok_or_else(|| "getAccountInfo missing base64 data".to_string())?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(data_b64)
            .map_err(|e| format!("getAccountInfo base64: {e}"))?;
        Ok(Some((owner, raw)))
    }

    fn get_signatures_for_address(
        &self,
        address_b58: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RpcSignatureInfo>, String> {
        let mut opts = serde_json::Map::new();
        opts.insert("commitment".into(), json!("finalized"));
        opts.insert("limit".into(), json!(limit));
        if let Some(b) = before {
            opts.insert("before".into(), json!(b));
        }
        let res = self.rpc_call(
            "getSignaturesForAddress",
            json!([address_b58, Value::Object(opts)]),
        )?;
        let arr = res
            .as_array()
            .ok_or_else(|| "getSignaturesForAddress not an array".to_string())?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(RpcSignatureInfo {
                signature: item
                    .get("signature")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "missing signature".to_string())?
                    .to_string(),
                slot: item
                    .get("slot")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "missing slot".to_string())?,
                err: item.get("err").filter(|e| !e.is_null()).cloned(),
            });
        }
        Ok(out)
    }

    fn get_transaction_raw(&self, signature: &str) -> Result<Option<Value>, String> {
        let res = self.rpc_call(
            "getTransaction",
            json!([signature, {
                "commitment": "finalized",
                "encoding": "json",
                "maxSupportedTransactionVersion": 0,
            }]),
        )?;
        if res.is_null() {
            Ok(None)
        } else {
            Ok(Some(res))
        }
    }
}

/// Configuration for one end-to-end collector cycle (`O-02`, `M3-P1-03`).
pub struct CollectorCycleConfig<'a> {
    pub env: OracleEnv,
    pub expected_genesis_hash: &'a str,
    pub window_start_slot: u64,
    pub finalized_slot: u64,
    /// Optional explicit payload `timestamp` (testing and replay only).
    ///
    /// When `None` (production), `run_collector_cycle` stamps `timestamp` and
    /// `expires_at = timestamp + ttl_s` from `clock` AFTER every RPC scan has
    /// completed, immediately before `build_snapshot_payload`, so a normal
    /// `216,000`-slot scan longer than `30` s never trips the signer's
    /// `<= 30` s clock-skew check (`N-O6`).
    pub timestamp: Option<i64>,
    /// Optional wall-clock override for `sign_snapshot_at` (testing only).
    /// When `None`, `run_collector_cycle` reads `clock` again right before
    /// signing (`N-O1`).
    pub sign_now_utc: Option<i64>,
    /// Wall-clock source (UTC seconds) for post-scan stamping and signing;
    /// `None` uses [`current_utc_seconds`]. Tests inject a simulated clock.
    pub clock: Option<&'a dyn Fn() -> Result<i64, String>>,
    pub ttl_s: i64,
    pub min_payout_lamports: u64,
    pub adapters_file: &'a CuratedAdaptersFile,
    pub avg_7d_daily_volume_lamports: &'a BTreeMap<String, u64>,
    pub tracked_assets: &'a [String],
    pub enabled_assets: &'a BTreeSet<String>,
    pub ever_observed_assets: &'a BTreeSet<String>,
    pub sol_usd: &'a SolUsdInput,
}

/// Output of one end-to-end collector cycle.
pub struct CollectorCycleOutput {
    pub sequence: u64,
    pub payload_sha256: String,
    pub finalized_blockhash: String,
    pub signed_envelope: Value,
    pub signed_json: String,
    pub bilateral_claims_count: usize,
}

/// Runs one complete deterministic oracle collector cycle:
/// `>= 2` distinct-host standard Solana RPCs -> `AdapterMonitor` -> raw Solana
/// `getTransaction` decode + `index_window_with_assets` -> `build_snapshot_payload`
/// -> `IsolatedOracleSigner` -> optional atomic write to `output_dir`.
pub fn run_collector_cycle(
    rpcs: &[&dyn StandardSolanaRpc],
    monitor: &mut AdapterMonitor,
    signer: &mut IsolatedOracleSigner,
    cfg: &CollectorCycleConfig<'_>,
    output_dir: Option<&Path>,
) -> Result<CollectorCycleOutput, String> {
    if rpcs.len() < 2 {
        return Err(format!(
            "oracle-collector requires >= 2 independent RPC endpoints, got {}",
            rpcs.len()
        ));
    }

    // 1. Validate >= 2 distinct registrable host_keys, genesis hash, and finalized_blockhash!
    let mut seen_hks = BTreeSet::new();
    let mut agreed_blockhash: Option<String> = None;
    for rpc in rpcs {
        let hk = host_key(rpc.endpoint_url())?;
        if !seen_hks.insert(hk.clone()) {
            return Err(format!("RPC endpoints share registrable host_key '{hk}'"));
        }
        let genesis = rpc.get_genesis_hash()?;
        if genesis != cfg.expected_genesis_hash {
            return Err(format!(
                "RPC '{}' genesis '{genesis}' != expected '{}'",
                rpc.endpoint_url(),
                cfg.expected_genesis_hash
            ));
        }
        let bh = rpc.get_blockhash_at_slot(cfg.finalized_slot)?;
        if let Some(ref base_bh) = agreed_blockhash {
            if *base_bh != bh {
                return Err(format!(
                    "RPC '{}' blockhash '{bh}' diverged from '{base_bh}' at slot {}",
                    rpc.endpoint_url(),
                    cfg.finalized_slot
                ));
            }
        } else {
            agreed_blockhash = Some(bh);
        }
    }
    let finalized_blockhash = agreed_blockhash.ok_or_else(|| "no RPC blockhash".to_string())?;

    // 2. Evaluate all curated adapters via AdapterMonitor (`Program`/`ProgramData` across all RPCs)
    let registry_sha256 = cfg.adapters_file.registry_sha256()?;
    let mut registered_adapters = BTreeMap::new();
    let mut adapter_health: BTreeMap<String, AdapterHealth> = BTreeMap::new();
    let mut quarantine_cutoffs: BTreeMap<String, u64> = BTreeMap::new();

    for ad in &cfg.adapters_file.adapters {
        registered_adapters.insert(ad.program_id.clone(), ad.deployer_fee_bps);
        let mut legs = Vec::new();
        for rpc in rpcs {
            if let Ok(obs) = fetch_adapter_program_data(*rpc, &ad.program_id) {
                legs.push(obs);
            }
        }
        let health = monitor.evaluate_at(ad, &registry_sha256, &legs, cfg.finalized_slot);
        if let Some(cutoff) = health.quarantine_since_slot {
            quarantine_cutoffs.insert(ad.program_id.clone(), cutoff);
        }
        adapter_health.insert(ad.program_id.clone(), health);
    }

    // 3. Fetch raw finalized Solana transactions from ALL RPCs and assert exact agreement
    let scan_start = cfg
        .window_start_slot
        .saturating_sub(DEFAULT_INIT_LOOKBACK_SLOTS);
    let mut baseline_txs: Option<Vec<FinalizedTx>> = None;
    for rpc in rpcs {
        let txs =
            fetch_adapter_transactions(*rpc, &registered_adapters, scan_start, cfg.finalized_slot)?;
        if let Some(ref base) = baseline_txs {
            if *base != txs {
                return Err(format!(
                    "RPC '{}' transaction stream diverged from baseline RPC",
                    rpc.endpoint_url()
                ));
            }
        } else {
            baseline_txs = Some(txs);
        }
    }
    let txs = baseline_txs.unwrap_or_default();

    // 4. Index & aggregate deterministically using shared parnote-oracle-verify engine
    let indexed = index_window_with_assets(
        &txs,
        &registered_adapters,
        &quarantine_cutoffs,
        cfg.window_start_slot,
        cfg.finalized_slot,
        cfg.min_payout_lamports,
        cfg.enabled_assets,
    );

    let read_clock = || -> Result<i64, String> {
        match cfg.clock {
            Some(clock) => clock(),
            None => current_utc_seconds(),
        }
    };
    // N-O6: stamp `timestamp` / `expires_at` only now, after the full RPC scan.
    let timestamp = match cfg.timestamp {
        Some(ts) => ts,
        None => read_clock()?,
    };
    let seq = signer.next_sequence();
    let prev_sha = signer.prev_snapshot_sha256().to_string();
    let payload = build_snapshot_payload(&SnapshotBuildInput {
        env: cfg.env,
        cluster_genesis_hash: cfg.expected_genesis_hash,
        finalized_slot: cfg.finalized_slot,
        finalized_blockhash: &finalized_blockhash,
        window_start_slot: cfg.window_start_slot,
        timestamp,
        ttl_s: cfg.ttl_s,
        sequence: seq,
        prev_snapshot_sha256: &prev_sha,
        min_payout_lamports: cfg.min_payout_lamports,
        adapters_file: cfg.adapters_file,
        adapter_health: &adapter_health,
        avg_7d_daily_volume_lamports: cfg.avg_7d_daily_volume_lamports,
        tracked_assets: cfg.tracked_assets,
        ever_observed_assets: cfg.ever_observed_assets,
        indexed: &indexed,
        sol_usd: cfg.sol_usd,
    })?;

    // 5. Sign via isolated stateful signer using fresh wall-clock time unless test override set
    let sign_now = match cfg.sign_now_utc {
        Some(ts) => ts,
        None => read_clock()?,
    };
    let (payload_sha256, signed_envelope) = signer.sign_snapshot_at(&payload, sign_now)?;
    let signed_json = serde_json::to_string_pretty(&signed_envelope)
        .map_err(|e| format!("serialize signed snapshot: {e}"))?;

    if let Some(dir) = output_dir {
        let out_path = dir.join(format!("snapshot_{seq}.json"));
        atomic_write_0600_fsync(&out_path, signed_json.as_bytes())?;
    }

    Ok(CollectorCycleOutput {
        sequence: seq,
        payload_sha256,
        finalized_blockhash,
        signed_envelope,
        signed_json,
        bilateral_claims_count: indexed.bilateral_claims.len(),
    })
}
