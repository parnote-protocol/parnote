// SPDX-License-Identifier: AGPL-3.0-or-later
//! The chain access of the embedded Zephyr wallet ([`crate::zephyr_embedded`]):
//! zephyr-rs's [`Daemon`] trait served by walletd's own Tor gate, and the
//! Node A / Node B cross-check every chain fact passes before the wallet uses
//! it.
//!
//! | Type | Role |
//! | :--- | :--- |
//! | [`TorDaemon`] | One `zephyrd`: `/get_blocks.bin`, `/get_hashes.bin`, `/get_outs.bin` (Epee) and the JSON endpoints, every request through [`HttpClient`] (onion, or HTTPS over Tor on Devnet). No socket of its own: Tor not `READY` is `E_TOR_DOWN` before any connection. |
//! | [`DualDaemon`] | Node A and Node B behind one [`Daemon`]: heights within `max_node_height_skew`, equal block hashes at the common height, equal block ids for every `get_blocks` batch tip, equal ring members, equal transaction facts. A disagreement is `E_NODES_DIVERGED`, never a guess. |
//! | [`ChainFacts`] | What the lock verdict needs beyond [`Daemon`]: per-transaction pool and double-spend facts, and the pool's transactions. |
//!
//! zephyr-rs's own `daemon::DaemonClient` opens clear-net `TcpStream`s; it is
//! never constructed here. Only its Epee response types are reused, so the
//! wire format stays the one zephyr-rs tests against the C++ reference.
//!
//! What is taken from Node A alone, and why that is safe:
//!
//! - the RingCT output distribution (decoy selection; a lying node can only
//!   skew privacy, and every ring member is then cross-checked);
//! - circulating supply and pricing history (conversions only: walletd builds
//!   same-asset transfers, never conversions);
//! - global output indices of a `get_blocks` batch (a wrong index makes a
//!   later spend invalid, so the network rejects it: fail closed);
//! - relays (`send_raw_transaction`): the transaction's fate is then read
//!   from both nodes.

use std::sync::Arc;

use cuprate_epee_encoding::{epee_object, from_bytes, to_bytes};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::types::Block;
use zephyr_wallet_rpc::daemon::{
    BlockAssetTypeOutputIndices, BlockCompleteEntry, BlockOutputIndices, BlocksResponse, DaemonError, DaemonInfo,
    DaemonTransaction, FeeEstimate, HashList, OutputDistribution, OutputKey, OutputQuery, SendRawTransactionResponse,
};
use zephyr_wallet_rpc::wallet::{Daemon, FEE_ESTIMATE_GRACE_BLOCKS, MAX_FEE_QUANTIZATION_MASK};

use crate::http::{HttpClient, ZEPHYR_DAEMON_MAX_RESPONSE};

/// The `status` of a [`DaemonError::Status`] raised when the two nodes
/// disagree (walletd's own wire code).
pub const DIVERGED: &str = "E_NODES_DIVERGED";

/// Ring members per `/get_outs.bin` request (zephyr-rs's chunk size).
const OUTS_CHUNK: usize = 1000;

/// One transaction as the daemons report it, with the facts the lock
/// predicate needs (`ESCROW_ED25519.md` Section 10.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxFact {
    pub tx_hash: String,
    pub in_pool: bool,
    /// `0` while in the pool.
    pub block_height: u64,
    /// `None`: the daemon did not say (fails the predicate closed).
    pub double_spend_seen: Option<bool>,
    pub blob: Vec<u8>,
}

/// One transaction of the daemon's pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolTx {
    pub tx_hash: String,
    pub blob: Vec<u8>,
    pub double_spend_seen: Option<bool>,
}

/// The chain facts of the lock verdict, beyond [`Daemon`].
pub trait ChainFacts: Daemon + Sync {
    /// `/gettransactions` with the pool and double-spend flags; unknown
    /// transactions are absent from the answer.
    fn tx_facts(&self, txids: &[String]) -> Result<Vec<TxFact>, DaemonError>;
    /// `/get_transaction_pool`.
    fn pool(&self) -> Result<Vec<PoolTx>, DaemonError>;
}

fn diverged(reason: impl Into<String>) -> DaemonError {
    DaemonError::Status { status: DIVERGED.into(), reason: reason.into() }
}

/// A fee quantization mask walletd accepts: `1..=MAX_FEE_QUANTIZATION_MASK`
/// (`E_BOUNDS` otherwise).
pub fn check_quantization_mask(mask: u64) -> Result<(), DaemonError> {
    if mask == 0 || mask > MAX_FEE_QUANTIZATION_MASK {
        return Err(DaemonError::Status {
            status: "E_BOUNDS".into(),
            reason: format!("fee_quantization_mask_out_of_bounds:{mask}"),
        });
    }
    Ok(())
}

fn check_status(status: &str, reason: &str) -> Result<(), DaemonError> {
    if status == "OK" {
        Ok(())
    } else {
        Err(DaemonError::Status { status: status.to_owned(), reason: reason.to_owned() })
    }
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    zephyr_crypto::from_hex(s).ok()?.try_into().ok()
}

// ------------------------------------------------------------------ Epee ----

#[derive(Debug, Clone, PartialEq, Eq)]
struct GetBlocksRequest {
    client: String,
    requested_info: u8,
    block_ids: HashList,
    start_height: u64,
    prune: bool,
    no_miner_tx: bool,
    pool_info_since: u64,
}
epee_object!(
    GetBlocksRequest,
    client: String,
    requested_info: u8 = 0_u8,
    block_ids: HashList,
    start_height: u64,
    prune: bool,
    no_miner_tx: bool = false,
    pool_info_since: u64 = 0_u64,
);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct GetBlocksResponse {
    status: String,
    untrusted: bool,
    credits: u64,
    top_hash: String,
    blocks: Vec<BlockCompleteEntry>,
    start_height: u64,
    current_height: u64,
    output_indices: Vec<BlockOutputIndices>,
    asset_type_output_indices: Vec<BlockAssetTypeOutputIndices>,
    daemon_time: u64,
}
epee_object!(
    GetBlocksResponse,
    status: String,
    untrusted: bool = false,
    credits: u64 = 0_u64,
    top_hash: String = String::new(),
    blocks: Vec<BlockCompleteEntry> = Vec::<BlockCompleteEntry>::new(),
    start_height: u64 = 0_u64,
    current_height: u64 = 0_u64,
    output_indices: Vec<BlockOutputIndices> = Vec::<BlockOutputIndices>::new(),
    asset_type_output_indices: Vec<BlockAssetTypeOutputIndices> = Vec::<BlockAssetTypeOutputIndices>::new(),
    daemon_time: u64 = 0_u64,
);

#[derive(Debug, Clone, PartialEq, Eq)]
struct GetHashesRequest {
    client: String,
    block_ids: HashList,
    start_height: u64,
}
epee_object!(GetHashesRequest, client: String, block_ids: HashList, start_height: u64,);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct GetHashesResponse {
    status: String,
    m_block_ids: HashList,
    start_height: u64,
    current_height: u64,
}
epee_object!(
    GetHashesResponse,
    status: String,
    m_block_ids: HashList = HashList::default(),
    start_height: u64 = 0_u64,
    current_height: u64 = 0_u64,
);

#[derive(Debug, Clone, PartialEq, Eq)]
struct GetOutputsRequest {
    client: String,
    outputs: Vec<OutputQuery>,
    get_txid: bool,
    asset_type: String,
}
epee_object!(
    GetOutputsRequest,
    client: String,
    outputs: Vec<OutputQuery>,
    get_txid: bool = true,
    asset_type: String,
);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct GetOutputsResponse {
    status: String,
    outs: Vec<OutputKey>,
}
epee_object!(GetOutputsResponse, status: String, outs: Vec<OutputKey> = Vec::<OutputKey>::new(),);

// ------------------------------------------------------------- TorDaemon ----

/// One `zephyrd` reached through walletd's Tor gate.
#[derive(Debug, Clone)]
pub struct TorDaemon {
    http: Arc<HttpClient>,
    base: String,
}

impl TorDaemon {
    /// `base` is the node's endpoint URL (`http://<onion>:<port>` or, on
    /// Devnet with HTTPS over Tor, `https://<name>`), as
    /// [`crate::endpoint::Endpoint::url`] gives it.
    pub fn new(http: Arc<HttpClient>, base: &str) -> Self {
        TorDaemon { http, base: base.trim_end_matches('/').to_owned() }
    }

    fn post(&self, path: &str, body: &[u8], content_type: &str) -> Result<Vec<u8>, DaemonError> {
        let url = format!("{}{path}", self.base);
        let r = self
            .http
            .request_bounded(
                "POST",
                &url,
                &[("Content-Type".into(), content_type.into())],
                Some(body),
                ZEPHYR_DAEMON_MAX_RESPONSE,
            )
            .map_err(|e| DaemonError::Http(e.reason()))?;
        if r.status != 200 {
            return Err(DaemonError::HttpStatus(r.status));
        }
        Ok(r.body)
    }

    fn epee<Req, Resp>(&self, path: &str, request: Req) -> Result<Resp, DaemonError>
    where
        Req: cuprate_epee_encoding::EpeeObject,
        Resp: cuprate_epee_encoding::EpeeObject,
    {
        let body = to_bytes(request).map_err(|e| DaemonError::Epee(e.to_string()))?.to_vec();
        let reply = self.post(path, &body, "application/octet-stream")?;
        from_bytes(&mut reply.as_slice()).map_err(|e| DaemonError::Epee(e.to_string()))
    }

    fn post_json<T: Serialize, R: DeserializeOwned>(&self, path: &str, request: &T) -> Result<R, DaemonError> {
        let body = serde_json::to_vec(request)?;
        let reply = self.post(path, &body, "application/json")?;
        Ok(serde_json::from_slice(&reply)?)
    }

    fn json_rpc<P: Serialize, R: DeserializeOwned>(&self, method: &str, params: &P) -> Result<R, DaemonError> {
        #[derive(Serialize)]
        struct Request<'a, P> {
            jsonrpc: &'a str,
            id: &'a str,
            method: &'a str,
            params: &'a P,
        }
        #[derive(Deserialize)]
        struct Response<R> {
            result: R,
        }
        let r: Response<R> = self.post_json("/json_rpc", &Request { jsonrpc: "2.0", id: "0", method, params })?;
        Ok(r.result)
    }
}

#[derive(Serialize)]
struct Empty {}

impl Daemon for TorDaemon {
    fn get_info(&self) -> Result<DaemonInfo, DaemonError> {
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(flatten)]
            info: DaemonInfo,
        }
        let r: Reply = self.post_json("/get_info", &Empty {})?;
        check_status(&r.status, "")?;
        Ok(r.info)
    }

    fn hard_fork_version(&self) -> Result<u8, DaemonError> {
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            version: u8,
        }
        let r: Reply = self.json_rpc("hard_fork_info", &Empty {})?;
        check_status(&r.status, "")?;
        Ok(r.version)
    }

    fn fee_estimate(&self) -> Result<FeeEstimate, DaemonError> {
        #[derive(Serialize)]
        struct Params {
            grace_blocks: u64,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(default)]
            fee: u64,
            #[serde(default)]
            quantization_mask: u64,
            #[serde(default)]
            fees: Vec<u64>,
        }
        let r: Reply = self.json_rpc("get_fee_estimate", &Params { grace_blocks: FEE_ESTIMATE_GRACE_BLOCKS })?;
        check_status(&r.status, "")?;
        Ok(FeeEstimate { fee: r.fee, quantization_mask: r.quantization_mask.max(1), fees: r.fees })
    }

    fn block_hash(&self, height: u64) -> Result<[u8; 32], DaemonError> {
        #[derive(Serialize)]
        struct Params {
            height: u64,
        }
        #[derive(Deserialize)]
        struct Header {
            hash: String,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            block_header: Header,
        }
        let r: Reply = self.json_rpc("getblockheaderbyheight", &Params { height })?;
        check_status(&r.status, "")?;
        hex32(&r.block_header.hash).ok_or_else(|| DaemonError::Http("invalid block hash".into()))
    }

    fn get_blocks(&self, block_ids: Vec<[u8; 32]>, start_height: u64) -> Result<BlocksResponse, DaemonError> {
        let r: GetBlocksResponse = self.epee(
            "/get_blocks.bin",
            GetBlocksRequest {
                client: String::new(),
                requested_info: 0,
                block_ids: HashList(block_ids),
                start_height,
                prune: false,
                no_miner_tx: false,
                pool_info_since: 0,
            },
        )?;
        check_status(&r.status, "")?;
        if r.blocks.iter().any(|b| b.pruned) {
            return Err(DaemonError::Http("pruned block returned to unpruned request".into()));
        }
        Ok(BlocksResponse {
            blocks: r.blocks,
            start_height: r.start_height,
            current_height: r.current_height,
            output_indices: r.output_indices,
            asset_type_output_indices: r.asset_type_output_indices,
            daemon_time: r.daemon_time,
        })
    }

    fn get_hashes(&self, block_ids: Vec<[u8; 32]>, start_height: u64) -> Result<(Vec<[u8; 32]>, u64), DaemonError> {
        let r: GetHashesResponse = self.epee(
            "/get_hashes.bin",
            GetHashesRequest { client: String::new(), block_ids: HashList(block_ids), start_height },
        )?;
        check_status(&r.status, "")?;
        Ok((r.m_block_ids.0, r.start_height))
    }

    fn output_distribution(&self, asset: &str, from_height: u64) -> Result<OutputDistribution, DaemonError> {
        #[derive(Serialize)]
        struct Params<'a> {
            amounts: [u64; 1],
            from_height: u64,
            to_height: u64,
            rct_asset_type: &'a str,
            cumulative: bool,
            binary: bool,
            compress: bool,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            distributions: Vec<OutputDistribution>,
        }
        let r: Reply = self.json_rpc(
            "get_output_distribution",
            &Params {
                amounts: [0],
                from_height,
                to_height: 0,
                rct_asset_type: asset,
                cumulative: false,
                binary: false,
                compress: false,
            },
        )?;
        check_status(&r.status, "")?;
        r.distributions.into_iter().next().ok_or_else(|| DaemonError::Http("missing amount-zero distribution".into()))
    }

    fn get_outs(&self, asset: &str, outputs: &[OutputQuery]) -> Result<Vec<OutputKey>, DaemonError> {
        let mut out = Vec::with_capacity(outputs.len());
        for chunk in outputs.chunks(OUTS_CHUNK) {
            let r: GetOutputsResponse = self.epee(
                "/get_outs.bin",
                GetOutputsRequest {
                    client: String::new(),
                    outputs: chunk.to_vec(),
                    get_txid: false,
                    asset_type: asset.to_owned(),
                },
            )?;
            check_status(&r.status, "")?;
            if r.outs.len() != chunk.len() {
                return Err(DaemonError::Http(format!(
                    "get_outs returned {} entries for {} requests",
                    r.outs.len(),
                    chunk.len()
                )));
            }
            out.extend(r.outs);
        }
        Ok(out)
    }

    fn pricing_record(&self, height: u64) -> Result<(PricingRecord, u8), DaemonError> {
        #[derive(Serialize)]
        struct Params {
            height: u64,
        }
        #[derive(Deserialize)]
        struct Header {
            major_version: u8,
            #[serde(default)]
            pricing_record: Option<PricingRecord>,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            block_header: Header,
        }
        let r: Reply = self.json_rpc("getblockheaderbyheight", &Params { height })?;
        check_status(&r.status, "")?;
        let record = r
            .block_header
            .pricing_record
            .ok_or_else(|| DaemonError::Http("block header has no pricing record".into()))?;
        Ok((record, r.block_header.major_version))
    }

    fn circulating_supply(&self) -> Result<Vec<(String, u64)>, DaemonError> {
        #[derive(Deserialize)]
        struct Entry {
            currency_label: String,
            amount: String,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(default)]
            supply_tally: Vec<Entry>,
        }
        let r: Reply = self.json_rpc("get_circulating_supply", &Empty {})?;
        check_status(&r.status, "")?;
        r.supply_tally
            .into_iter()
            .map(|e| {
                let amount = e.amount.parse::<u128>().map_err(|_| DaemonError::Http("invalid supply amount".into()))?;
                Ok((e.currency_label, u64::try_from(amount).unwrap_or(u64::MAX)))
            })
            .collect()
    }

    fn pricing_record_history(&self) -> Result<Vec<PricingRecord>, DaemonError> {
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(default)]
            pricing_record_history: Vec<PricingRecord>,
        }
        let r: Reply = self.json_rpc("get_pricing_record_history", &Empty {})?;
        check_status(&r.status, "")?;
        Ok(r.pricing_record_history)
    }

    fn send_raw_transaction(
        &self,
        tx_hex: &str,
        do_not_relay: bool,
    ) -> Result<SendRawTransactionResponse, DaemonError> {
        #[derive(Serialize)]
        struct Request<'a> {
            tx_as_hex: &'a str,
            do_not_relay: bool,
            do_sanity_checks: bool,
        }
        let r: SendRawTransactionResponse = self
            .post_json("/send_raw_transaction", &Request { tx_as_hex: tx_hex, do_not_relay, do_sanity_checks: true })?;
        check_status(&r.status, &r.reason)?;
        Ok(r)
    }

    fn get_transactions(&self, txids: &[String]) -> Result<Vec<DaemonTransaction>, DaemonError> {
        Ok(self
            .tx_facts(txids)?
            .into_iter()
            .map(|f| DaemonTransaction {
                as_hex: zephyr_crypto::to_hex(&f.blob),
                tx_hash: f.tx_hash,
                in_pool: f.in_pool,
                block_height: f.block_height,
            })
            .collect())
    }
}

impl ChainFacts for TorDaemon {
    fn tx_facts(&self, txids: &[String]) -> Result<Vec<TxFact>, DaemonError> {
        #[derive(Serialize)]
        struct Request<'a> {
            txs_hashes: &'a [String],
            decode_as_json: bool,
            prune: bool,
        }
        #[derive(Deserialize)]
        struct Entry {
            tx_hash: String,
            #[serde(default)]
            as_hex: String,
            in_pool: bool,
            #[serde(default)]
            block_height: u64,
            #[serde(default)]
            double_spend_seen: Option<bool>,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(default)]
            txs: Vec<Entry>,
        }
        if txids.is_empty() {
            return Ok(Vec::new());
        }
        let r: Reply =
            self.post_json("/gettransactions", &Request { txs_hashes: txids, decode_as_json: false, prune: false })?;
        check_status(&r.status, "")?;
        r.txs
            .into_iter()
            .map(|e| {
                let blob =
                    zephyr_crypto::from_hex(&e.as_hex).map_err(|_| DaemonError::Http("invalid as_hex".into()))?;
                Ok(TxFact {
                    tx_hash: e.tx_hash.to_ascii_lowercase(),
                    in_pool: e.in_pool,
                    block_height: if e.in_pool { 0 } else { e.block_height },
                    double_spend_seen: e.double_spend_seen,
                    blob,
                })
            })
            .collect()
    }

    fn pool(&self) -> Result<Vec<PoolTx>, DaemonError> {
        #[derive(Deserialize)]
        struct Entry {
            id_hash: String,
            tx_blob: String,
            #[serde(default)]
            double_spend_seen: Option<bool>,
        }
        #[derive(Deserialize)]
        struct Reply {
            status: String,
            #[serde(default)]
            transactions: Vec<Entry>,
        }
        let r: Reply = self.post_json("/get_transaction_pool", &Empty {})?;
        check_status(&r.status, "")?;
        r.transactions
            .into_iter()
            .map(|e| {
                let blob =
                    zephyr_crypto::from_hex(&e.tx_blob).map_err(|_| DaemonError::Http("invalid tx_blob".into()))?;
                Ok(PoolTx { tx_hash: e.id_hash.to_ascii_lowercase(), blob, double_spend_seen: e.double_spend_seen })
            })
            .collect()
    }
}

// ------------------------------------------------------------ DualDaemon ----

/// Node A and Node B behind one [`Daemon`] (see the module docs).
#[derive(Clone)]
pub struct DualDaemon {
    a: Arc<dyn ChainFacts + Send + Sync>,
    b: Arc<dyn ChainFacts + Send + Sync>,
    max_skew: u64,
}

impl core::fmt::Debug for DualDaemon {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DualDaemon").field("max_skew", &self.max_skew).finish_non_exhaustive()
    }
}

impl DualDaemon {
    pub fn new(a: Arc<dyn ChainFacts + Send + Sync>, b: Arc<dyn ChainFacts + Send + Sync>, max_skew: u64) -> Self {
        DualDaemon { a, b, max_skew }
    }

    /// Both nodes' block hash at `height`: equal and non-zero, or diverged.
    fn agreed_hash(&self, height: u64) -> Result<[u8; 32], DaemonError> {
        let ha = self.a.block_hash(height)?;
        let hb = self.b.block_hash(height)?;
        if ha == [0; 32] || hb == [0; 32] {
            return Err(diverged("zero_block_hash"));
        }
        if ha != hb {
            return Err(diverged(format!("block_hash_mismatch_at_{height}")));
        }
        Ok(ha)
    }
}

/// Merges one transaction's facts from both nodes, conservatively: known to
/// one node only is still pending; mined only when both say mined at the same
/// height; any other disagreement is divergence.
fn merge_fact(a: Option<&TxFact>, b: Option<&TxFact>) -> Result<Option<TxFact>, DaemonError> {
    match (a, b) {
        (None, None) => Ok(None),
        (Some(x), None) | (None, Some(x)) => Ok(Some(TxFact { in_pool: true, block_height: 0, ..x.clone() })),
        (Some(x), Some(y)) => {
            if x.blob != y.blob {
                return Err(diverged("tx_blob_mismatch"));
            }
            let double_spend_seen = match (x.double_spend_seen, y.double_spend_seen) {
                (Some(p), Some(q)) => Some(p || q),
                (Some(true), None) | (None, Some(true)) => Some(true),
                _ => None,
            };
            let (in_pool, block_height) = match (x.in_pool, y.in_pool) {
                (false, false) if x.block_height == y.block_height => (false, x.block_height),
                (false, false) => return Err(diverged("tx_block_height_mismatch")),
                _ => (true, 0),
            };
            Ok(Some(TxFact {
                tx_hash: x.tx_hash.clone(),
                in_pool,
                block_height,
                double_spend_seen,
                blob: x.blob.clone(),
            }))
        }
    }
}

impl Daemon for DualDaemon {
    /// Both nodes: non-zero heights within the skew, and the same block at
    /// the lower node's top. The answer carries the lower height.
    fn get_info(&self) -> Result<DaemonInfo, DaemonError> {
        let ia = self.a.get_info()?;
        let ib = self.b.get_info()?;
        if ia.height == 0 || ib.height == 0 {
            return Err(diverged("zero_height"));
        }
        if ia.height.abs_diff(ib.height) > self.max_skew {
            return Err(diverged("height_skew"));
        }
        let common = ia.height.min(ib.height);
        self.agreed_hash(common - 1)?;
        Ok(DaemonInfo { height: common, target_height: ia.target_height.max(ib.target_height), ..ia })
    }

    fn hard_fork_version(&self) -> Result<u8, DaemonError> {
        let (va, vb) = (self.a.hard_fork_version()?, self.b.hard_fork_version()?);
        if va != vb {
            return Err(diverged("hard_fork_mismatch"));
        }
        Ok(va)
    }

    /// The higher of both nodes' per-byte fees at every priority (zephyr-rs
    /// then caps it at `max_fee_per_byte`). The quantization mask is a
    /// consensus constant (`10^(12 - 8)` in C++), so it must be the same on
    /// both nodes (else `E_NODES_DIVERGED`) and within
    /// [`MAX_FEE_QUANTIZATION_MASK`] (else `E_BOUNDS`): a hostile mask would
    /// round every fee up to its own step.
    fn fee_estimate(&self) -> Result<FeeEstimate, DaemonError> {
        let (fa, fb) = (self.a.fee_estimate()?, self.b.fee_estimate()?);
        if fa.quantization_mask != fb.quantization_mask {
            return Err(diverged("fee_quantization_mask_mismatch"));
        }
        check_quantization_mask(fa.quantization_mask)?;
        let n = fa.fees.len().max(fb.fees.len());
        let fees =
            (0..n).map(|i| fa.fees.get(i).copied().unwrap_or(0).max(fb.fees.get(i).copied().unwrap_or(0))).collect();
        Ok(FeeEstimate { fee: fa.fee.max(fb.fee), quantization_mask: fa.quantization_mask, fees })
    }

    fn block_hash(&self, height: u64) -> Result<[u8; 32], DaemonError> {
        self.agreed_hash(height)
    }

    /// Node A's batch, anchored by Node B: the batch is cut at Node B's tip
    /// (the rest comes with a later refresh), and the id of its last block
    /// must be Node B's block hash at that height. The wallet itself checks
    /// that every block links to its parent and that every transaction blob
    /// is the one its block commits to, so the anchor covers the batch.
    fn get_blocks(&self, block_ids: Vec<[u8; 32]>, start_height: u64) -> Result<BlocksResponse, DaemonError> {
        let mut r = self.a.get_blocks(block_ids, start_height)?;
        let b_height = self.b.get_info()?.height;
        let keep = usize::try_from(b_height.saturating_sub(r.start_height)).unwrap_or(usize::MAX);
        if r.blocks.len() > keep {
            if r.output_indices.len() < r.blocks.len() || r.asset_type_output_indices.len() < r.blocks.len() {
                return Err(DaemonError::Http("get_blocks output indices do not cover the blocks".into()));
            }
            r.blocks.truncate(keep);
            r.output_indices.truncate(keep);
            r.asset_type_output_indices.truncate(keep);
            r.current_height = r.current_height.min(b_height);
        }
        if let Some(last) = r.blocks.last() {
            let block = Block::from_bytes(&last.block).map_err(|e| DaemonError::Http(format!("block: {e}")))?;
            let height = r.start_height + r.blocks.len() as u64 - 1;
            let id: [u8; 32] = block.id();
            if self.b.block_hash(height)? != id {
                return Err(diverged(format!("block_id_mismatch_at_{height}")));
            }
        }
        Ok(r)
    }

    /// The hashes both nodes agree on (their common prefix, from the same
    /// start height).
    fn get_hashes(&self, block_ids: Vec<[u8; 32]>, start_height: u64) -> Result<(Vec<[u8; 32]>, u64), DaemonError> {
        let (ha, sa) = self.a.get_hashes(block_ids.clone(), start_height)?;
        let (hb, sb) = self.b.get_hashes(block_ids, start_height)?;
        if sa != sb {
            return Err(diverged("hashes_start_mismatch"));
        }
        let n = ha.len().min(hb.len());
        if ha[..n] != hb[..n] {
            return Err(diverged("hashes_mismatch"));
        }
        Ok((ha[..n].to_vec(), sa))
    }

    fn output_distribution(&self, asset: &str, from_height: u64) -> Result<OutputDistribution, DaemonError> {
        self.a.output_distribution(asset, from_height)
    }

    /// Node A's ring members, each checked against Node B's (key, commitment
    /// and global index).
    fn get_outs(&self, asset: &str, outputs: &[OutputQuery]) -> Result<Vec<OutputKey>, DaemonError> {
        let oa = self.a.get_outs(asset, outputs)?;
        let ob = self.b.get_outs(asset, outputs)?;
        if oa.len() != ob.len()
            || oa.iter().zip(&ob).any(|(x, y)| x.key != y.key || x.mask != y.mask || x.output_id != y.output_id)
        {
            return Err(diverged("ring_member_mismatch"));
        }
        Ok(oa)
    }

    fn pricing_record(&self, height: u64) -> Result<(PricingRecord, u8), DaemonError> {
        let (ra, va) = self.a.pricing_record(height)?;
        let (rb, vb) = self.b.pricing_record(height)?;
        if va != vb || serde_json::to_value(&ra)? != serde_json::to_value(&rb)? {
            return Err(diverged("pricing_record_mismatch"));
        }
        Ok((ra, va))
    }

    fn circulating_supply(&self) -> Result<Vec<(String, u64)>, DaemonError> {
        self.a.circulating_supply()
    }

    fn pricing_record_history(&self) -> Result<Vec<PricingRecord>, DaemonError> {
        self.a.pricing_record_history()
    }

    fn send_raw_transaction(
        &self,
        tx_hex: &str,
        do_not_relay: bool,
    ) -> Result<SendRawTransactionResponse, DaemonError> {
        self.a.send_raw_transaction(tx_hex, do_not_relay)
    }

    fn get_transactions(&self, txids: &[String]) -> Result<Vec<DaemonTransaction>, DaemonError> {
        Ok(self
            .tx_facts(txids)?
            .into_iter()
            .map(|f| DaemonTransaction {
                as_hex: zephyr_crypto::to_hex(&f.blob),
                tx_hash: f.tx_hash,
                in_pool: f.in_pool,
                block_height: f.block_height,
            })
            .collect())
    }
}

impl ChainFacts for DualDaemon {
    fn tx_facts(&self, txids: &[String]) -> Result<Vec<TxFact>, DaemonError> {
        let fa = self.a.tx_facts(txids)?;
        let fb = self.b.tx_facts(txids)?;
        let mut out = Vec::new();
        for id in txids {
            let id = id.to_ascii_lowercase();
            let x = fa.iter().find(|f| f.tx_hash == id);
            let y = fb.iter().find(|f| f.tx_hash == id);
            if let Some(f) = merge_fact(x, y)? {
                out.push(f);
            }
        }
        Ok(out)
    }

    /// Node A's pool (a lock seen only there is reported pending, never
    /// confirmed: confirmation needs both nodes through [`Self::tx_facts`]).
    fn pool(&self) -> Result<Vec<PoolTx>, DaemonError> {
        self.a.pool()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(pool: bool, h: u64, ds: Option<bool>, blob: &[u8]) -> TxFact {
        TxFact { tx_hash: "aa".repeat(32), in_pool: pool, block_height: h, double_spend_seen: ds, blob: blob.to_vec() }
    }

    #[test]
    fn facts_merge_conservatively() {
        // One node only: pending, whatever it claims.
        let m = merge_fact(Some(&fact(false, 90, Some(false), b"t")), None).unwrap().unwrap();
        assert!(m.in_pool && m.block_height == 0);
        // Both mined at the same height: mined.
        let m = merge_fact(Some(&fact(false, 90, Some(false), b"t")), Some(&fact(false, 90, Some(false), b"t")))
            .unwrap()
            .unwrap();
        assert!(!m.in_pool && m.block_height == 90 && m.double_spend_seen == Some(false));
        // One in the pool: pending.
        let m = merge_fact(Some(&fact(true, 0, Some(false), b"t")), Some(&fact(false, 90, Some(false), b"t")))
            .unwrap()
            .unwrap();
        assert!(m.in_pool);
        // A double spend seen by either node is seen; an unknown flag stays unknown.
        let m = merge_fact(Some(&fact(true, 0, Some(true), b"t")), Some(&fact(true, 0, None, b"t"))).unwrap().unwrap();
        assert_eq!(m.double_spend_seen, Some(true));
        let m = merge_fact(Some(&fact(true, 0, Some(false), b"t")), Some(&fact(true, 0, None, b"t"))).unwrap().unwrap();
        assert_eq!(m.double_spend_seen, None);
        // Different heights or blobs: diverged.
        let e = merge_fact(Some(&fact(false, 90, None, b"t")), Some(&fact(false, 91, None, b"t"))).unwrap_err();
        assert!(matches!(e, DaemonError::Status { ref status, .. } if status == DIVERGED));
        assert!(merge_fact(Some(&fact(true, 0, None, b"t")), Some(&fact(true, 0, None, b"u"))).is_err());
        assert_eq!(merge_fact(None, None).unwrap(), None);
    }

    #[test]
    fn epee_requests_round_trip() {
        let req = GetBlocksRequest {
            client: String::new(),
            requested_info: 0,
            block_ids: HashList(vec![[7; 32], [9; 32]]),
            start_height: 12,
            prune: false,
            no_miner_tx: false,
            pool_info_since: 0,
        };
        let bytes = to_bytes(req.clone()).unwrap().to_vec();
        let back: GetBlocksRequest = from_bytes(&mut bytes.as_slice()).unwrap();
        assert_eq!(back, req);
        let q = GetOutputsRequest {
            client: String::new(),
            outputs: vec![OutputQuery { amount: 0, index: 5, is_global_out: false }],
            get_txid: false,
            asset_type: "ZSD".into(),
        };
        let bytes = to_bytes(q.clone()).unwrap().to_vec();
        let back: GetOutputsRequest = from_bytes(&mut bytes.as_slice()).unwrap();
        assert_eq!(back, q);
    }
}
