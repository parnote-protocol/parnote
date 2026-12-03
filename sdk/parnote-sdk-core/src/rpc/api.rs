// SPDX-License-Identifier: MIT OR Apache-2.0
//! Typed Solana JSON-RPC calls on top of the router.

use alloc::{string::String, vec::Vec};

use serde_json::{Value, json};

use crate::{
    error::{Result, err},
    platform::{Clock, HttpTransport},
    rpc::{
        Route, Router,
        quorum::{base64_decode, base64_encode, decode_account},
    },
    solana::{
        compute_budget::PriorityFeePolicy,
        message::{Transaction, decode_transaction},
        pubkey::Pubkey,
        rent::RentFloor,
    },
};

/// `maxSupportedTransactionVersion` of every transaction read (Tx v1,
/// SIMD-0385): a v1 pool event must never halt sync.
pub const MAX_SUPPORTED_TX_VERSION: u64 = 1;

/// Outcome of a fan-out broadcast.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broadcast {
    /// Endpoints that acknowledged with the transaction's own signature.
    pub acks: Vec<String>,
    /// Endpoints that answered with a different signature (lying or broken).
    pub mismatched: Vec<String>,
    /// Endpoints that failed.
    pub failed: Vec<String>,
}

fn send_params(wire: &[u8]) -> Value {
    json!([base64_encode(wire), {"encoding": "base64", "skipPreflight": true, "maxRetries": 0}])
}

fn sig_matches(v: &Value, sig: &[u8; 64]) -> bool {
    v.as_str().and_then(|s| bs58::decode(s).into_vec().ok()).is_some_and(|b| b.as_slice() == sig)
}

/// A `"finalized"` blockhash and the last block height it is valid for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizedBlockhash {
    pub blockhash: [u8; 32],
    pub last_valid_block_height: u64,
}

/// One account returned by `getProgramAccounts`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramAccount {
    pub pubkey: Pubkey,
    pub owner: Pubkey,
    pub lamports: u64,
    pub data: Vec<u8>,
}

/// Simulation outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Simulation {
    pub units_consumed: u64,
    pub err: Option<Value>,
    pub logs: Vec<String>,
}

fn u64_of(v: &Value, what: &str) -> Result<u64> {
    v.as_u64().ok_or_else(|| err!(Rpc, "{what} is not a u64"))
}

impl<T: HttpTransport, C: Clock> Router<T, C> {
    /// `getLatestBlockhash` at `"finalized"` (Section 6.4 items 1 and 2(a)),
    /// on the safety route. The engine bounds `lastValidBlockHeight` against
    /// the quorum height before it records the transaction.
    pub async fn finalized_blockhash(&self) -> Result<FinalizedBlockhash> {
        let v = self.call(Route::Safety, "getLatestBlockhash", json!([{"commitment": "finalized"}])).await?;
        let val = v.get("value").ok_or_else(|| err!(Rpc, "no value"))?;
        let bh = Pubkey::from_base58(
            val.get("blockhash").and_then(Value::as_str).ok_or_else(|| err!(Rpc, "no blockhash"))?,
        )?;
        Ok(FinalizedBlockhash {
            blockhash: bh.0,
            last_valid_block_height: u64_of(&val["lastValidBlockHeight"], "lastValidBlockHeight")?,
        })
    }

    /// `getBlockHeight` at `"finalized"` from one safety-route endpoint
    /// (diagnostics only; the in-flight rule uses [`Router::quorum_height`]).
    pub async fn finalized_block_height(&self) -> Result<u64> {
        let v = self.call(Route::Safety, "getBlockHeight", json!([{"commitment": "finalized"}])).await?;
        u64_of(&v, "block height")
    }

    /// `getMinimumBalanceForRentExemption(0)` plus the current epoch. Never a
    /// constant (Gate 2 `E-2`, SIMD-0437).
    pub async fn rent_floor(&self) -> Result<RentFloor> {
        let lamports = u64_of(
            &self
                .call(Route::Generic, "getMinimumBalanceForRentExemption", json!([0, {"commitment": "finalized"}]))
                .await?,
            "rent",
        )?;
        let epoch = self.call(Route::Generic, "getEpochInfo", json!([{"commitment": "finalized"}])).await?;
        RentFloor::from_rpc(lamports, epoch.get("epoch").and_then(Value::as_u64).unwrap_or(0))
    }

    /// Balance at `"confirmed"` (only used for SIMD-0392 destination checks).
    pub async fn balance(&self, key: &Pubkey) -> Result<u64> {
        let v = self.call(Route::Generic, "getBalance", json!([key.to_base58(), {"commitment": "confirmed"}])).await?;
        u64_of(&v["value"], "balance")
    }

    /// `getAccountInfo` (single provider; never used for a safety decision).
    pub async fn account(&self, key: &Pubkey, commitment: &str) -> Result<Option<(Vec<u8>, Pubkey, u64)>> {
        let v = self
            .call(
                Route::Generic,
                "getAccountInfo",
                json!([key.to_base58(), {"commitment": commitment, "encoding": "base64"}]),
            )
            .await?;
        decode_account(&v["value"])
    }

    /// `getProgramAccounts` from up to two distinct user-configured `gpa`
    /// operators (registry nodes never serve `gpa`), merged as a union by
    /// account address: one endpoint that omits an account cannot hide it.
    /// Every candidate still needs a quorum read before it is trusted.
    pub async fn program_accounts_union(
        &self,
        program: &Pubkey,
        data_size: usize,
        memcmp: Option<(usize, &[u8])>,
    ) -> Result<Vec<ProgramAccount>> {
        let mut filters = alloc::vec![json!({"dataSize": data_size})];
        if let Some((off, bytes)) = memcmp {
            filters.push(json!({"memcmp": {"offset": off, "bytes": bs58::encode(bytes).into_string()}}));
        }
        let params =
            json!([program.to_base58(), {"commitment": "finalized", "encoding": "base64", "filters": filters}]);
        let legs = match self.quorum_call_route(Route::Gpa, "getProgramAccounts", params.clone(), 2).await {
            Ok(l) => l,
            // Fewer than two gpa operators configured: one leg is all there is.
            Err(crate::Error::Quorum(_)) => {
                let v = self.call(Route::Gpa, "getProgramAccounts", params).await?;
                alloc::vec![crate::rpc::QuorumLeg { operator_id: String::new(), url: String::new(), result: v }]
            }
            Err(e) => return Err(e),
        };
        let mut out: Vec<ProgramAccount> = Vec::new();
        for l in legs {
            let arr = l.result.as_array().ok_or_else(|| err!(Rpc, "getProgramAccounts result is not an array"))?;
            for e in arr {
                let pubkey = Pubkey::from_base58(e["pubkey"].as_str().ok_or_else(|| err!(Rpc, "no pubkey"))?)?;
                let (data, owner, lamports) =
                    decode_account(&e["account"])?.ok_or_else(|| err!(Rpc, "null account"))?;
                if !out.iter().any(|a| a.pubkey == pubkey) {
                    out.push(ProgramAccount { pubkey, owner, lamports, data });
                }
            }
        }
        Ok(out)
    }

    /// `true` if any of up to two distinct bulk operators reports finalized
    /// signature history for `address` (the gap-limit "used" test of seed
    /// recovery: history survives account closure).
    pub async fn address_used(&self, address: &Pubkey) -> Result<bool> {
        let params = json!([address.to_base58(), {"commitment": "finalized", "limit": 1}]);
        let legs = match self.quorum_call_route(Route::Bulk, "getSignaturesForAddress", params.clone(), 2).await {
            Ok(l) => l,
            Err(crate::Error::Quorum(_)) => {
                let v = self.call(Route::Bulk, "getSignaturesForAddress", params).await?;
                alloc::vec![crate::rpc::QuorumLeg { operator_id: String::new(), url: String::new(), result: v }]
            }
            Err(e) => return Err(e),
        };
        Ok(legs.iter().any(|l| l.result.as_array().is_some_and(|a| !a.is_empty())))
    }

    /// `getProgramAccounts` with `dataSize` and one `memcmp` filter, at `"finalized"`.
    pub async fn program_accounts(
        &self,
        program: &Pubkey,
        data_size: usize,
        memcmp: Option<(usize, &[u8])>,
    ) -> Result<Vec<ProgramAccount>> {
        let mut filters = alloc::vec![json!({"dataSize": data_size})];
        if let Some((off, bytes)) = memcmp {
            filters.push(json!({"memcmp": {"offset": off, "bytes": bs58::encode(bytes).into_string()}}));
        }
        let v = self
            .call(
                Route::Gpa,
                "getProgramAccounts",
                json!([program.to_base58(), {"commitment": "finalized", "encoding": "base64", "filters": filters}]),
            )
            .await?;
        let arr = v.as_array().ok_or_else(|| err!(Rpc, "getProgramAccounts result is not an array"))?;
        arr.iter()
            .map(|e| {
                let pubkey = Pubkey::from_base58(e["pubkey"].as_str().ok_or_else(|| err!(Rpc, "no pubkey"))?)?;
                let (data, owner, lamports) =
                    decode_account(&e["account"])?.ok_or_else(|| err!(Rpc, "null account"))?;
                Ok(ProgramAccount { pubkey, owner, lamports, data })
            })
            .collect()
    }

    /// `simulateTransaction` (signature verification off, blockhash replaced).
    pub async fn simulate(&self, tx: &Transaction) -> Result<Simulation> {
        let v = self
            .call(
                Route::Generic,
                "simulateTransaction",
                json!([base64_encode(&tx.serialize()), {"encoding": "base64", "sigVerify": false, "replaceRecentBlockhash": true, "commitment": "confirmed"}]),
            )
            .await?;
        let val = &v["value"];
        Ok(Simulation {
            units_consumed: val.get("unitsConsumed").and_then(Value::as_u64).unwrap_or(0),
            err: val.get("err").filter(|e| !e.is_null()).cloned(),
            logs: val
                .get("logs")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|l| l.as_str().map(String::from)).collect())
                .unwrap_or_default(),
        })
    }

    /// `getRecentPrioritizationFees` for the writable accounts, bounded by policy.
    pub async fn bounded_unit_price(
        &self,
        writable: &[Pubkey],
        cu_limit: u32,
        policy: &PriorityFeePolicy,
    ) -> Result<u64> {
        let keys: Vec<String> = writable.iter().take(128).map(|k| k.to_base58()).collect();
        let v = self.call(Route::Generic, "getRecentPrioritizationFees", json!([keys])).await?;
        let samples: Vec<u64> = v
            .as_array()
            .map(|a| a.iter().filter_map(|e| e.get("prioritizationFee").and_then(Value::as_u64)).collect())
            .unwrap_or_default();
        Ok(crate::solana::compute_budget::choose_unit_price(&samples, cu_limit, policy))
    }

    /// `sendTransaction` on the safety route (no preflight: the SDK simulated
    /// already). The returned signature must equal the transaction's own;
    /// a mismatch or any JSON-RPC error fails over to the next endpoint.
    /// Callers that send a secret-carrying transaction must hold a
    /// `SecretBroadcast` WAL receipt first and should use
    /// [`Router::broadcast_all`].
    pub async fn send(&self, tx: &Transaction) -> Result<String> {
        let wire = tx.serialize();
        let sig = tx.signature();
        let mut last = err!(NoEndpoint, "no safety endpoint acknowledged the transaction");
        for (url, r) in self.call_all(Route::Safety, "sendTransaction", send_params(&wire)).await {
            match r {
                Ok(v) if sig_matches(&v, &sig) => return Ok(bs58::encode(sig).into_string()),
                Ok(_) => last = err!(Rpc, "{url} returned a signature that is not the transaction's"),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Fans one signed transaction out to every reachable safety-route
    /// endpoint (quorum endpoints first; registry nodes only with the opt-in)
    /// and reports which acknowledged it with its own signature. Used for
    /// every send and rebroadcast of `claim(s_b)` / `refund(s_a)`.
    pub async fn broadcast_all(&self, wire: &[u8]) -> Result<Broadcast> {
        let d = decode_transaction(wire)?;
        let sig = *d.signatures.first().ok_or_else(|| err!(Encoding, "unsigned transaction"))?;
        let mut b = Broadcast { acks: Vec::new(), mismatched: Vec::new(), failed: Vec::new() };
        for (url, r) in self.call_all(Route::Safety, "sendTransaction", send_params(wire)).await {
            match r {
                Ok(v) if sig_matches(&v, &sig) => b.acks.push(url),
                Ok(_) => b.mismatched.push(url),
                Err(_) => b.failed.push(url),
            }
        }
        Ok(b)
    }

    /// Sends through a `private` endpoint first (no public mempool gossip);
    /// falls back to the safety route when none is configured or all fail.
    pub async fn send_private_first(&self, tx: &Transaction) -> Result<String> {
        let wire = tx.serialize();
        let sig = tx.signature();
        for url in self.endpoints().into_iter().filter(|e| e.caps.private && !e.registry).map(|e| e.url) {
            if let Ok(v) = self.call_url(&url, "sendTransaction", send_params(&wire)).await
                && sig_matches(&v, &sig)
            {
                return Ok(bs58::encode(sig).into_string());
            }
        }
        self.send(tx).await
    }

    /// `getSignatureStatuses` from one safety-route endpoint: `Some(finalized?)`
    /// if known (diagnostics; the engine uses [`Router::quorum_landed`]).
    pub async fn signature_finalized(&self, sig: &[u8; 64]) -> Result<Option<bool>> {
        let v = self
            .call(
                Route::Safety,
                "getSignatureStatuses",
                json!([[bs58::encode(sig).into_string()], {"searchTransactionHistory": true}]),
            )
            .await?;
        let s = &v["value"][0];
        if s.is_null() {
            return Ok(None);
        }
        Ok(Some(s.get("confirmationStatus").and_then(Value::as_str) == Some("finalized") && s["err"].is_null()))
    }

    /// `getSignaturesForAddress` page (newest first).
    pub async fn signatures_for_address(
        &self,
        address: &Pubkey,
        before: Option<&str>,
        until: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, u64, bool)>> {
        let mut o = json!({"commitment": "finalized", "limit": limit.min(1000)});
        if let Some(b) = before {
            o["before"] = json!(b);
        }
        if let Some(u) = until {
            o["until"] = json!(u);
        }
        let v = self.call(Route::Bulk, "getSignaturesForAddress", json!([address.to_base58(), o])).await?;
        let arr = v.as_array().ok_or_else(|| err!(Rpc, "not an array"))?;
        arr.iter()
            .map(|e| {
                Ok((
                    e["signature"].as_str().ok_or_else(|| err!(Rpc, "no signature"))?.into(),
                    u64_of(&e["slot"], "slot")?,
                    e["err"].is_null(),
                ))
            })
            .collect()
    }

    fn tx_params(sig: &str) -> Value {
        json!([sig, {"commitment": "finalized", "encoding": "base64", "maxSupportedTransactionVersion": MAX_SUPPORTED_TX_VERSION}])
    }

    fn tx_cache_key(sig: &str) -> String {
        alloc::format!("getTransaction:{sig}")
    }

    /// `getTransaction` at `"finalized"`, base64, legacy / v0 / v1. The answer
    /// is cached only after its first signature equals `sig` and every
    /// signature verifies strictly against the message (finalized data is
    /// immutable, but a lying endpoint's answer must never be cached). It is
    /// still a single-endpoint read: fields outside the pool's sync
    /// accumulator (depositor, amounts) need [`Router::quorum_transaction`]
    /// or a proof check before a verifier relies on them.
    pub async fn finalized_transaction(&self, sig: &str) -> Result<Value> {
        let key = Self::tx_cache_key(sig);
        if let Some(v) = self.cache_get(&key) {
            return Ok(v);
        }
        let v = self.call(Route::Bulk, "getTransaction", Self::tx_params(sig)).await?;
        if v.is_null() {
            return Ok(v);
        }
        verify_tx_json(&v, sig)?;
        self.cache_put(key, v.clone());
        Ok(v)
    }

    /// Evicts a cached transaction (after an accumulator mismatch, so the
    /// replay fetches it again, from another endpoint).
    pub fn evict_transaction(&self, sig: &str) -> bool {
        self.cache_evict(&Self::tx_cache_key(sig))
    }

    /// `getTransaction` from `>= 2` distinct bulk-capable operators and hosts
    /// (user-configured, never registry nodes) that agree byte for byte on
    /// the transaction, `meta.err`, `meta.loadedAddresses`,
    /// `meta.innerInstructions` and the slot. Never cached.
    pub async fn quorum_transaction(&self, sig: &str) -> Result<Value> {
        let legs = self.quorum_call_route(Route::Bulk, "getTransaction", Self::tx_params(sig), 2).await?;
        let proj = |v: &Value| {
            json!([
                v["transaction"],
                v["slot"],
                v["meta"]["err"],
                v["meta"]["loadedAddresses"],
                v["meta"]["innerInstructions"]
            ])
        };
        let mut agree: Vec<&crate::rpc::QuorumLeg> = Vec::new();
        let first = legs.first().map(|l| proj(&l.result)).ok_or_else(|| err!(Quorum, "no legs"))?;
        for l in &legs {
            if proj(&l.result) == first {
                agree.push(l);
            }
        }
        if !crate::rpc::quorum::diverse(&agree) {
            return Err(err!(Quorum, "getTransaction legs disagree"));
        }
        let v = agree[0].result.clone();
        verify_tx_json(&v, sig)?;
        Ok(v)
    }
}

/// Checks a `getTransaction` JSON answer: the base64 transaction decodes,
/// its first signature is `sig` and every signature verifies strictly.
pub fn verify_tx_json(v: &Value, sig: &str) -> Result<()> {
    let raw = v["transaction"].get(0).and_then(Value::as_str).ok_or_else(|| err!(Rpc, "no base64 transaction"))?;
    let tx = decode_transaction(&base64_decode(raw)?)?;
    let want = bs58::decode(sig).into_vec().map_err(|_| err!(Encoding, "signature is not base58"))?;
    if tx.signatures.first().map(|s| s.as_slice()) != Some(want.as_slice()) {
        return Err(err!(Rpc, "getTransaction returned another transaction"));
    }
    if !tx.signatures_verify() {
        return Err(err!(Crypto, "getTransaction answer carries an invalid signature"));
    }
    Ok(())
}
