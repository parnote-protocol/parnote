// SPDX-License-Identifier: MIT OR Apache-2.0
//! Real standard Solana JSON-RPC 2-RPC deterministic replay verifier (`O-01`, `M3-P1-01`).
//!
//! Uses ONLY standard Solana JSON-RPC methods (`getGenesisHash`, `getBlock`,
//! `getAccountInfo`, `getSignaturesForAddress`, `getTransaction` at
//! `commitment: "finalized"`) across `>= 2` endpoints with distinct registrable
//! `host_key`s. Recomputes BOTH `claims_root_sha256` AND the full `payload_jcs`
//! (`spot_sol_e8`, `ma_24h_sol_e8`, `sources[]`, `status`, `cross_rates`)
//! byte-for-byte from raw finalized Solana transactions.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    claims::compute_claims_root_sha256,
    engine::{
        AdapterHealth, CuratedAdaptersFile, ProgramDataLeg, SnapshotBuildInput, SolUsdInput,
        SolUsdSample, build_snapshot_payload, default_enabled_assets,
        evaluate_adapter_leg_outcomes, index_window_with_assets,
    },
    jcs::canonical_json,
    snapshot::VerifiedSnapshot,
    solana_tx::{
        BPF_LOADER_UPGRADEABLE_ID, FinalizedTx, ObservedProgramData,
        decode_program_account_to_program_data, decode_program_data_account, host_key,
        parse_raw_solana_tx_json, redact_rpc_url,
    },
};

/// Maximum slots before `window_start_slot` to scan for `Init`/`SetReady`
/// transactions belonging to claims landing inside `[window_start_slot, finalized_slot]`.
pub const DEFAULT_INIT_LOOKBACK_SLOTS: u64 = 432_000;
/// Maximum number of cached RPC items per category in [`BoundedCachedRpc`].
pub const MAX_REPLAY_CACHE_ENTRIES: usize = 8_192;
/// Hard ceiling on distinct signatures processed per RPC in [`fetch_adapter_transactions`].
pub const MAX_REPLAY_SIGNATURES: usize = 200_000;

struct BoundedMap<K: Ord + Clone, V: Clone> {
    cap: usize,
    entries: BTreeMap<K, V>,
    order: VecDeque<K>,
}

impl<K: Ord + Clone, V: Clone> BoundedMap<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, k: &K) -> Option<V> {
        self.entries.get(k).cloned()
    }

    fn insert(&mut self, k: K, v: V) {
        if self.entries.contains_key(&k) {
            self.entries.insert(k, v);
            return;
        }
        while self.entries.len() >= self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(k.clone());
        self.entries.insert(k, v);
    }
}

/// Bounded per-RPC cache wrapping any [`StandardSolanaRpc`] implementation so
/// repeated finalized lookups (`getGenesisHash`, `getBlock`, `getAccountInfo`,
/// `getTransaction`) are deduplicated without unbounded memory growth.
pub struct BoundedCachedRpc<'a> {
    inner: &'a dyn StandardSolanaRpc,
    genesis: RefCell<Option<String>>,
    blockhashes: RefCell<BoundedMap<u64, String>>,
    accounts: RefCell<BoundedMap<String, Option<(String, Vec<u8>)>>>,
    transactions: RefCell<BoundedMap<String, Option<Value>>>,
}

impl<'a> BoundedCachedRpc<'a> {
    pub fn new(inner: &'a dyn StandardSolanaRpc, max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            inner,
            genesis: RefCell::new(None),
            blockhashes: RefCell::new(BoundedMap::new(cap)),
            accounts: RefCell::new(BoundedMap::new(cap)),
            transactions: RefCell::new(BoundedMap::new(cap)),
        }
    }
}

impl StandardSolanaRpc for BoundedCachedRpc<'_> {
    fn endpoint_url(&self) -> &str {
        self.inner.endpoint_url()
    }

    fn get_genesis_hash(&self) -> Result<String, String> {
        if let Some(g) = self.genesis.borrow().as_ref() {
            return Ok(g.clone());
        }
        let g = self.inner.get_genesis_hash()?;
        *self.genesis.borrow_mut() = Some(g.clone());
        Ok(g)
    }

    fn get_blockhash_at_slot(&self, slot: u64) -> Result<String, String> {
        if let Some(bh) = self.blockhashes.borrow().get(&slot) {
            return Ok(bh);
        }
        let bh = self.inner.get_blockhash_at_slot(slot)?;
        self.blockhashes.borrow_mut().insert(slot, bh.clone());
        Ok(bh)
    }

    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String> {
        let key = pubkey_b58.to_string();
        if let Some(cached) = self.accounts.borrow().get(&key) {
            return Ok(cached);
        }
        let acct = self.inner.get_account_info_raw(pubkey_b58)?;
        self.accounts.borrow_mut().insert(key, acct.clone());
        Ok(acct)
    }

    fn get_signatures_for_address(
        &self,
        address_b58: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RpcSignatureInfo>, String> {
        self.inner
            .get_signatures_for_address(address_b58, before, limit)
    }

    fn get_transaction_raw(&self, signature: &str) -> Result<Option<Value>, String> {
        let key = signature.to_string();
        if let Some(cached) = self.transactions.borrow().get(&key) {
            return Ok(cached);
        }
        let tx = self.inner.get_transaction_raw(signature)?;
        self.transactions.borrow_mut().insert(key, tx.clone());
        Ok(tx)
    }
}

/// One signature summary returned by standard Solana `getSignaturesForAddress`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcSignatureInfo {
    pub signature: String,
    pub slot: u64,
    pub err: Option<Value>,
}

/// Abstract standard Solana JSON-RPC client for deterministic 2-RPC replay.
/// Every method maps 1:1 to a real Solana JSON-RPC 2.0 endpoint at `finalized`.
pub trait StandardSolanaRpc {
    /// Endpoint URL (validated for distinct registrable `host_key`s).
    fn endpoint_url(&self) -> &str;
    /// Standard `getGenesisHash`.
    fn get_genesis_hash(&self) -> Result<String, String>;
    /// Standard `getBlock(slot, {commitment: "finalized", transactionDetails: "none", rewards: false})` -> `blockhash`.
    fn get_blockhash_at_slot(&self, slot: u64) -> Result<String, String>;
    /// Standard `getAccountInfo(pubkey, {commitment: "finalized", encoding: "base64"})` -> `(owner_b58, raw_bytes)`.
    fn get_account_info_raw(&self, pubkey_b58: &str) -> Result<Option<(String, Vec<u8>)>, String>;
    /// Standard `getSignaturesForAddress(address, {commitment: "finalized", before, limit})`.
    fn get_signatures_for_address(
        &self,
        address_b58: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<Vec<RpcSignatureInfo>, String>;
    /// Standard `getTransaction(sig, {commitment: "finalized", encoding: "json", maxSupportedTransactionVersion: 0})`.
    fn get_transaction_raw(&self, signature: &str) -> Result<Option<Value>, String>;
}

/// Optional replay context for off-chain/historical inputs (defaults are
/// extracted deterministically from the snapshot payload when omitted).
#[derive(Clone, Debug, Default)]
pub struct ReplayContext {
    pub init_lookback_slots: Option<u64>,
    pub enabled_assets: Option<BTreeSet<String>>,
    pub ever_observed_assets: Option<BTreeSet<String>>,
    pub last_verified_clean_slots: BTreeMap<String, u64>,
    /// Adapters already marked `QUARANTINED` in the immediately preceding snapshot
    /// under the same `registry_sha256` (`program_id -> quarantine_since_slot`),
    /// so multi-cycle replay sets `newly_quarantined = false` (`N-O1`).
    pub previously_quarantined_adapters: BTreeMap<String, u64>,
    pub trade_time_sol_usd_by_slot: BTreeMap<u64, u64>,
    pub sol_usd_at_last_swap_e8: Option<u64>,
    pub max_feed_age_s: Option<i64>,
}

impl ReplayContext {
    /// Extracts replay state from a verified immediately preceding snapshot
    /// whenever `registry_sha256` matches:
    ///
    /// - sticky already-quarantined adapters, so multi-cycle replay preserves
    ///   `newly_quarantined = false` and the original `quarantine_since_slot` (`N-O1`);
    /// - `last_verified_clean_slots[program_id] = prev.finalized_slot` for every
    ///   adapter the preceding snapshot verified clean (`ACTIVE`, `PROBATION` or
    ///   `INFORMATIONAL`), mirroring `AdapterMonitor`, which advances the clean slot
    ///   to the cycle's finalized slot exactly on those statuses. This lets the
    ///   transition cycle in which an adapter is newly quarantined reproduce the
    ///   signer's cutoff `min(observed_slot, last_verified_clean_slot + 1)` (`G3-F15`).
    ///   `UNVERIFIED` (the signer keeps an older clean slot) and `QUARANTINED`
    ///   adapters get no entry.
    pub fn from_prev_snapshot(
        prev: &VerifiedSnapshot,
        adapters_file: &CuratedAdaptersFile,
    ) -> Self {
        let mut ctx = Self::default();
        if adapters_file.registry_sha256().ok().as_deref() != Some(prev.registry_sha256.as_str()) {
            return ctx;
        }
        let mut clean: BTreeSet<String> = BTreeSet::new();
        let mut not_clean: BTreeSet<String> = BTreeSet::new();
        if let Some(assets) = prev.payload.get("assets").and_then(Value::as_array) {
            for a in assets {
                if let Some(srcs) = a.get("sources").and_then(Value::as_array) {
                    for src in srcs {
                        let Some(pid) = src.get("program_id").and_then(Value::as_str) else {
                            continue;
                        };
                        match src.get("status").and_then(Value::as_str) {
                            Some("QUARANTINED") => {
                                if let Some(since) =
                                    src.get("quarantine_since_slot").and_then(Value::as_u64)
                                {
                                    ctx.previously_quarantined_adapters
                                        .entry(pid.to_string())
                                        .or_insert(since);
                                }
                                not_clean.insert(pid.to_string());
                            }
                            Some("ACTIVE" | "PROBATION" | "INFORMATIONAL") => {
                                clean.insert(pid.to_string());
                            }
                            _ => {
                                not_clean.insert(pid.to_string());
                            }
                        }
                    }
                }
            }
        }
        // An adapter listed under several assets must be clean in every listing.
        for pid in clean.difference(&not_clean) {
            ctx.last_verified_clean_slots
                .insert(pid.clone(), prev.finalized_slot);
        }
        ctx
    }
}

/// Summary produced by [`replay_verify_snapshot`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub sequence: u64,
    pub window_start_slot: u64,
    pub finalized_slot: u64,
    pub finalized_blockhash: String,
    pub rpc_count: usize,
    pub distinct_host_keys: Vec<String>,
    pub claims_count: usize,
    pub recomputed_claims_root_sha256: String,
    pub snapshot_claims_root_sha256: String,
    pub payload_jcs_sha256: String,
    pub exact_payload_match: bool,
}

/// Reads one adapter's BPF Loader Upgradeable `Program` and `ProgramData`
/// accounts from a standard Solana RPC, distinguishing transient RPC transport
/// failures (`Err`) from deterministic finalized on-chain account anomalies
/// (`Ok(ProgramDataLeg::Invalid(reason))`, e.g., closed `ProgramData`).
pub fn fetch_adapter_program_data_leg(
    rpc: &dyn StandardSolanaRpc,
    program_id_b58: &str,
) -> Result<ProgramDataLeg, String> {
    let Some((prog_owner, prog_bytes)) = rpc.get_account_info_raw(program_id_b58)? else {
        return Ok(ProgramDataLeg::Invalid(format!(
            "adapter Program account '{program_id_b58}' missing or closed"
        )));
    };
    if prog_owner != BPF_LOADER_UPGRADEABLE_ID {
        return Ok(ProgramDataLeg::Invalid(format!(
            "adapter '{program_id_b58}' owner '{prog_owner}' != {BPF_LOADER_UPGRADEABLE_ID}"
        )));
    }
    let pdata_b58 = match decode_program_account_to_program_data(&prog_bytes) {
        Ok(pd) => pd,
        Err(reason) => return Ok(ProgramDataLeg::Invalid(reason)),
    };
    let Some((pd_owner, pd_bytes)) = rpc.get_account_info_raw(&pdata_b58)? else {
        return Ok(ProgramDataLeg::Invalid(format!(
            "adapter ProgramData account '{pdata_b58}' missing or closed"
        )));
    };
    if pd_owner != BPF_LOADER_UPGRADEABLE_ID {
        return Ok(ProgramDataLeg::Invalid(format!(
            "ProgramData '{pdata_b58}' owner '{pd_owner}' != {BPF_LOADER_UPGRADEABLE_ID}"
        )));
    }
    match decode_program_data_account(&pd_bytes) {
        Ok(obs) => Ok(ProgramDataLeg::Present(obs)),
        Err(reason) => Ok(ProgramDataLeg::Invalid(reason)),
    }
}

/// Reads and verifies one adapter's BPF Loader Upgradeable `Program` and
/// `ProgramData` accounts from a standard Solana RPC.
pub fn fetch_adapter_program_data(
    rpc: &dyn StandardSolanaRpc,
    program_id_b58: &str,
) -> Result<ObservedProgramData, String> {
    match fetch_adapter_program_data_leg(rpc, program_id_b58)? {
        ProgramDataLeg::Present(obs) => Ok(obs),
        ProgramDataLeg::Invalid(reason) => Err(reason),
    }
}

/// Fetches all finalized transactions for `registered_adapters` over
/// `[scan_start_slot, finalized_slot]` from one standard Solana RPC via
/// paginated `getSignaturesForAddress` + `getTransaction`.
pub fn fetch_adapter_transactions(
    rpc: &dyn StandardSolanaRpc,
    registered_adapters: &BTreeMap<String, u16>,
    scan_start_slot: u64,
    finalized_slot: u64,
) -> Result<Vec<FinalizedTx>, String> {
    let mut seen_sigs = BTreeSet::new();
    let mut txs = Vec::new();

    for adapter_pid in registered_adapters.keys() {
        let mut before: Option<String> = None;
        let mut pages = 0usize;
        loop {
            pages += 1;
            if pages > 1_000 {
                return Err(format!(
                    "getSignaturesForAddress pagination exceeded limit for {adapter_pid}"
                ));
            }
            let batch = rpc.get_signatures_for_address(adapter_pid, before.as_deref(), 1_000)?;
            if batch.is_empty() {
                break;
            }
            let mut reached_before_window = false;
            for info in &batch {
                if info.slot > finalized_slot {
                    continue;
                }
                if info.slot < scan_start_slot {
                    reached_before_window = true;
                    break;
                }
                if info.err.as_ref().is_some_and(|e| !e.is_null()) {
                    continue;
                }
                if !seen_sigs.insert(info.signature.clone()) {
                    continue;
                }
                if seen_sigs.len() > MAX_REPLAY_SIGNATURES {
                    return Err(format!(
                        "replay exceeded {MAX_REPLAY_SIGNATURES} distinct signatures for {adapter_pid}"
                    ));
                }
                if let Some(raw_tx) = rpc.get_transaction_raw(&info.signature)?
                    && let Ok(parsed) = parse_raw_solana_tx_json(&raw_tx, registered_adapters)
                {
                    txs.push(parsed);
                }
            }
            if reached_before_window || batch.len() < 1_000 {
                break;
            }
            before = batch.last().map(|s| s.signature.clone());
        }
    }

    txs.sort_by(|a, b| (a.slot, a.signature.as_str()).cmp(&(b.slot, b.signature.as_str())));
    Ok(txs)
}

/// Replays `[window_start_slot, finalized_slot]` across `>= 2` distinct-host
/// standard Solana JSON-RPC endpoints and verifies exact byte-for-byte parity of:
/// 1. `getGenesisHash` and `getBlock(finalized_slot).blockhash` across all RPCs
/// 2. `Program` / `ProgramData` accounts (ELF SHA-256, `upgrade_authority`, `slot`) across all RPCs
/// 3. Raw finalized transactions decoded from `getSignaturesForAddress` + `getTransaction` across all RPCs
/// 4. Recomputed `claims_root_sha256` against the signed snapshot
/// 5. Full recomputed `payload_jcs` (`spot_sol_e8`, `ma_24h_sol_e8`, `sources[]`, `status`,
///    `cross_rates`) byte-for-byte against the signed snapshot (`O-01`, `M3-P1-01`).
pub fn replay_verify_snapshot(
    snapshot: &VerifiedSnapshot,
    adapters_file: &CuratedAdaptersFile,
    rpcs: &[&dyn StandardSolanaRpc],
    expected_genesis_hash: &str,
    ctx: &ReplayContext,
) -> Result<ReplayReport, String> {
    if rpcs.len() < 2 {
        return Err(format!(
            "deterministic replay requires >= 2 independent finalized RPCs, got {}",
            rpcs.len()
        ));
    }

    // 1. Verify curated adapters file hash matches signed snapshot.registry_sha256!
    let adapters_sha = adapters_file.registry_sha256()?;
    if adapters_sha != snapshot.registry_sha256 {
        return Err(format!(
            "adapters file registry_sha256 '{adapters_sha}' != signed snapshot '{}'",
            snapshot.registry_sha256
        ));
    }

    // Wrap each RPC leg in a bounded cache so repeated finalized reads do not
    // duplicate RPC traffic or grow memory unboundedly.
    let cached_rpcs: Vec<BoundedCachedRpc<'_>> = rpcs
        .iter()
        .map(|&r| BoundedCachedRpc::new(r, MAX_REPLAY_CACHE_ENTRIES))
        .collect();

    // 2. Enforce >= 2 distinct registrable host_keys!
    let mut seen_host_keys = BTreeSet::new();
    let mut seen_urls = BTreeSet::new();
    for rpc in &cached_rpcs {
        let url = rpc.endpoint_url();
        let shown = redact_rpc_url(url);
        if !seen_urls.insert(url.to_string()) {
            return Err(format!("duplicate RPC URL '{shown}' in replay set"));
        }
        let hk = host_key(url)?;
        if !seen_host_keys.insert(hk.clone()) {
            return Err(format!(
                "RPC endpoints share registrable host_key '{hk}'; replay requires >= 2 distinct host_keys"
            ));
        }
    }

    // 3. Verify genesis hash & finalized blockhash across ALL RPCs!
    for rpc in &cached_rpcs {
        let shown = redact_rpc_url(rpc.endpoint_url());
        let genesis = rpc.get_genesis_hash()?;
        if genesis != expected_genesis_hash {
            return Err(format!(
                "RPC '{shown}' genesis hash '{genesis}' != expected '{expected_genesis_hash}'"
            ));
        }
        let bh = rpc.get_blockhash_at_slot(snapshot.finalized_slot)?;
        if bh != snapshot.finalized_blockhash {
            return Err(format!(
                "RPC '{shown}' finalized_blockhash at slot {} is '{bh}' != signed snapshot '{}'",
                snapshot.finalized_slot, snapshot.finalized_blockhash
            ));
        }
    }

    // 4. Verify Program / ProgramData for every registered adapter across ALL RPCs!
    let mut registered_adapters = BTreeMap::new();
    let mut adapter_health: BTreeMap<String, AdapterHealth> = BTreeMap::new();
    let mut quarantine_cutoffs: BTreeMap<String, u64> = BTreeMap::new();

    for ad in &adapters_file.adapters {
        registered_adapters.insert(ad.program_id.clone(), ad.deployer_fee_bps);
        let mut legs = Vec::with_capacity(cached_rpcs.len());
        for rpc in &cached_rpcs {
            let obs = fetch_adapter_program_data_leg(rpc, &ad.program_id)?;
            legs.push(obs);
        }
        let clean_slot = ctx.last_verified_clean_slots.get(&ad.program_id).copied();
        let mut health =
            evaluate_adapter_leg_outcomes(ad, &legs, clean_slot, snapshot.finalized_slot);
        if let Some(&prev_cutoff) = ctx.previously_quarantined_adapters.get(&ad.program_id)
            && health.status == crate::engine::AdapterRuntimeStatus::Quarantined
        {
            health.newly_quarantined = false;
            health.quarantine_since_slot = Some(prev_cutoff);
        }
        if let Some(cutoff) = health.quarantine_since_slot {
            quarantine_cutoffs.insert(ad.program_id.clone(), cutoff);
        }
        adapter_health.insert(ad.program_id.clone(), health);
    }

    // 5. Fetch & cross-check raw finalized Solana transactions across ALL RPCs!
    let lookback = ctx
        .init_lookback_slots
        .unwrap_or(DEFAULT_INIT_LOOKBACK_SLOTS);
    let scan_start = snapshot.window_start_slot.saturating_sub(lookback);
    let mut baseline_txs: Option<Vec<FinalizedTx>> = None;
    for rpc in &cached_rpcs {
        let txs = fetch_adapter_transactions(
            rpc,
            &registered_adapters,
            scan_start,
            snapshot.finalized_slot,
        )?;
        if let Some(ref base) = baseline_txs {
            if *base != txs {
                return Err(format!(
                    "RPC '{}' finalized transaction set diverged from baseline RPC",
                    redact_rpc_url(rpc.endpoint_url())
                ));
            }
        } else {
            baseline_txs = Some(txs);
        }
    }
    let txs = baseline_txs.unwrap_or_default();

    // 6. Re-index window using exact shared engine!
    let min_payout_lamports: u64 = snapshot
        .payload
        .get("min_payout_lamports")
        .and_then(Value::as_str)
        .ok_or_else(|| "snapshot missing min_payout_lamports".to_string())?
        .parse()
        .map_err(|_| "snapshot min_payout_lamports not u64 string".to_string())?;

    let tracked_assets: Vec<String> = snapshot
        .payload
        .get("assets")
        .and_then(Value::as_array)
        .ok_or_else(|| "snapshot missing assets array".to_string())?
        .iter()
        .filter_map(|a| a.get("asset").and_then(Value::as_str).map(String::from))
        .collect();

    let enabled_assets = ctx.enabled_assets.clone().unwrap_or_else(|| {
        let mut s = default_enabled_assets();
        for a in &tracked_assets {
            s.insert(a.clone());
        }
        s
    });

    let indexed = index_window_with_assets(
        &txs,
        &registered_adapters,
        &quarantine_cutoffs,
        snapshot.window_start_slot,
        snapshot.finalized_slot,
        min_payout_lamports,
        &enabled_assets,
    );

    // 7. Recompute & verify `claims_root_sha256`!
    let recomputed_root = compute_claims_root_sha256(&indexed.bilateral_claims);
    if recomputed_root != snapshot.claims_root_sha256 {
        return Err(format!(
            "recomputed claims_root_sha256 '{recomputed_root}' != signed snapshot '{}'",
            snapshot.claims_root_sha256
        ));
    }

    // 8. Reconstruct full snapshot payload via deterministic integer-only aggregator
    //    and assert BYTE-FOR-BYTE equality of `payload_jcs` (catching tampered
    //    spot, ma_24h, sources, weights, coverage, status, or cross_rates)!
    let mut avg_7d_map: BTreeMap<String, u64> = BTreeMap::new();
    let mut ever_observed: BTreeSet<String> = ctx.ever_observed_assets.clone().unwrap_or_default();
    if let Some(assets_arr) = snapshot.payload.get("assets").and_then(Value::as_array) {
        for a in assets_arr {
            if let Some(sym) = a.get("asset").and_then(Value::as_str)
                && a.get("status").and_then(Value::as_str) != Some("UNINITIALIZED")
            {
                ever_observed.insert(sym.to_string());
            }
            if let Some(srcs) = a.get("sources").and_then(Value::as_array) {
                for src in srcs {
                    if let (Some(pid), Some(avg_str)) = (
                        src.get("program_id").and_then(Value::as_str),
                        src.get("avg_7d_daily_volume_lamports")
                            .and_then(Value::as_str),
                    ) && let Ok(v) = avg_str.parse::<u64>()
                    {
                        avg_7d_map.entry(pid.to_string()).or_insert(v);
                    }
                }
            }
        }
    }

    let sol_usd_obj = snapshot
        .payload
        .get("sol_usd")
        .and_then(Value::as_object)
        .ok_or_else(|| "snapshot missing sol_usd object".to_string())?;
    let feeds: Vec<SolUsdSample> = sol_usd_obj
        .get("feeds_used")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|f| {
                    Some(SolUsdSample {
                        source: f.get("source")?.as_str()?.to_string(),
                        price_e8: f.get("price_e8")?.as_str()?.parse().ok()?,
                        timestamp: f.get("timestamp")?.as_i64()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let pyth_cluster = sol_usd_obj
        .get("pyth_cluster")
        .and_then(Value::as_str)
        .unwrap_or("devnet")
        .to_string();
    let pyth_price_e8 = sol_usd_obj
        .get("pyth_price_e8")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok());
    let pyth_slot = sol_usd_obj.get("pyth_slot").and_then(Value::as_u64);

    let sol_usd_at_last_swap_e8 = match sol_usd_obj.get("sol_usd_at_last_swap_e8") {
        Some(Value::Null) => None,
        Some(Value::String(s)) => {
            Some(s.parse::<u64>().map_err(|_| {
                "snapshot sol_usd.sol_usd_at_last_swap_e8 not u64 string".to_string()
            })?)
        }
        Some(_) => {
            return Err("snapshot sol_usd.sol_usd_at_last_swap_e8 must be string or null".into());
        }
        None => ctx.sol_usd_at_last_swap_e8,
    };
    let max_feed_age_s = match sol_usd_obj.get("max_feed_age_s") {
        Some(v) => v
            .as_i64()
            .ok_or_else(|| "snapshot sol_usd.max_feed_age_s must be i64".to_string())?,
        None => ctx.max_feed_age_s.unwrap_or(60),
    };
    let trade_time_sol_usd_by_slot = match sol_usd_obj.get("trade_time_sol_usd_by_slot") {
        Some(Value::Object(map)) => {
            let mut out = BTreeMap::new();
            for (k, v) in map {
                let slot = k.parse::<u64>().map_err(|_| {
                    "snapshot sol_usd.trade_time_sol_usd_by_slot key not u64".to_string()
                })?;
                let price = v
                    .as_str()
                    .ok_or_else(|| {
                        "snapshot sol_usd.trade_time_sol_usd_by_slot value must be string"
                            .to_string()
                    })?
                    .parse::<u64>()
                    .map_err(|_| {
                        "snapshot sol_usd.trade_time_sol_usd_by_slot value not u64".to_string()
                    })?;
                out.insert(slot, price);
            }
            out
        }
        Some(_) => {
            return Err("snapshot sol_usd.trade_time_sol_usd_by_slot must be object".into());
        }
        None => ctx.trade_time_sol_usd_by_slot.clone(),
    };

    let sol_usd_input = SolUsdInput {
        feeds,
        pyth_cluster,
        pyth_price_e8,
        pyth_slot,
        sol_usd_at_last_swap_e8,
        max_feed_age_s,
        trade_time_sol_usd_by_slot,
    };

    let ttl_s = snapshot
        .expires_at
        .checked_sub(snapshot.timestamp)
        .ok_or_else(|| "snapshot TTL underflow".to_string())?;

    let recomputed_payload = build_snapshot_payload(&SnapshotBuildInput {
        env: snapshot.env,
        cluster_genesis_hash: expected_genesis_hash,
        finalized_slot: snapshot.finalized_slot,
        finalized_blockhash: &snapshot.finalized_blockhash,
        window_start_slot: snapshot.window_start_slot,
        timestamp: snapshot.timestamp,
        ttl_s,
        sequence: snapshot.sequence,
        prev_snapshot_sha256: &snapshot.prev_snapshot_sha256,
        min_payout_lamports,
        adapters_file,
        adapter_health: &adapter_health,
        avg_7d_daily_volume_lamports: &avg_7d_map,
        tracked_assets: &tracked_assets,
        ever_observed_assets: &ever_observed,
        indexed: &indexed,
        sol_usd: &sol_usd_input,
    })?;

    let recomputed_jcs = canonical_json(&recomputed_payload)?;
    if recomputed_jcs != snapshot.payload_jcs {
        return Err(
            "recomputed deterministic payload_jcs diverged from signed snapshot (tampered spot/ma/sources/status/cross_rates)"
                .into(),
        );
    }

    Ok(ReplayReport {
        sequence: snapshot.sequence,
        window_start_slot: snapshot.window_start_slot,
        finalized_slot: snapshot.finalized_slot,
        finalized_blockhash: snapshot.finalized_blockhash.clone(),
        rpc_count: rpcs.len(),
        distinct_host_keys: seen_host_keys.into_iter().collect(),
        claims_count: indexed.bilateral_claims.len(),
        recomputed_claims_root_sha256: recomputed_root,
        snapshot_claims_root_sha256: snapshot.claims_root_sha256.clone(),
        payload_jcs_sha256: snapshot.payload_sha256_hex.clone(),
        exact_payload_match: true,
    })
}
