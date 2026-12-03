// SPDX-License-Identifier: MIT OR Apache-2.0
//! Typed Solana JSON-RPC calls on top of the router.

use alloc::{string::String, vec::Vec};

use serde_json::{Value, json};

use crate::{
    error::{Result, err},
    platform::{Clock, HttpTransport},
    rpc::{
        Route, Router,
        quorum::{base64_encode, decode_account},
    },
    solana::{compute_budget::PriorityFeePolicy, message::Transaction, pubkey::Pubkey, rent::RentFloor},
};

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
    /// `getLatestBlockhash` at `"finalized"` (Section 6.4 items 1 and 2(a)).
    pub async fn finalized_blockhash(&self) -> Result<FinalizedBlockhash> {
        let v = self.call(Route::Generic, "getLatestBlockhash", json!([{"commitment": "finalized"}])).await?;
        let val = v.get("value").ok_or_else(|| err!(Rpc, "no value"))?;
        let bh = Pubkey::from_base58(
            val.get("blockhash").and_then(Value::as_str).ok_or_else(|| err!(Rpc, "no blockhash"))?,
        )?;
        Ok(FinalizedBlockhash {
            blockhash: bh.0,
            last_valid_block_height: u64_of(&val["lastValidBlockHeight"], "lastValidBlockHeight")?,
        })
    }

    /// `getBlockHeight` at `"finalized"` (in-flight rule, Section 6.4 item 5).
    pub async fn finalized_block_height(&self) -> Result<u64> {
        let v = self.call(Route::Generic, "getBlockHeight", json!([{"commitment": "finalized"}])).await?;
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

    /// `sendTransaction` (no preflight: the SDK simulated already). Returns the
    /// base58 signature. Callers that send a secret-carrying transaction must
    /// hold a `SecretBroadcast` WAL receipt first (see `swap::engine`).
    pub async fn send(&self, tx: &Transaction) -> Result<String> {
        let v = self
            .call(
                Route::Generic,
                "sendTransaction",
                json!([base64_encode(&tx.serialize()), {"encoding": "base64", "skipPreflight": true, "maxRetries": 0}]),
            )
            .await?;
        v.as_str().map(String::from).ok_or_else(|| err!(Rpc, "sendTransaction returned no signature"))
    }

    /// Sends through a `private` endpoint first (no public mempool gossip);
    /// falls back to the generic route when none is configured or all fail.
    pub async fn send_private_first(&self, tx: &Transaction) -> Result<String> {
        let body =
            json!([base64_encode(&tx.serialize()), {"encoding": "base64", "skipPreflight": true, "maxRetries": 0}]);
        for url in self.endpoints().into_iter().filter(|e| e.caps.private).map(|e| e.url) {
            if let Ok(v) = self.call_url(&url, "sendTransaction", body.clone()).await
                && let Some(s) = v.as_str()
            {
                return Ok(s.into());
            }
        }
        self.send(tx).await
    }

    /// `getSignatureStatuses`: `Some(finalized?)` if known.
    pub async fn signature_finalized(&self, sig: &[u8; 64]) -> Result<Option<bool>> {
        let v = self
            .call(
                Route::Generic,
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

    /// `getTransaction` at `"finalized"`, base64 (cached: finalized data is immutable).
    pub async fn finalized_transaction(&self, sig: &str) -> Result<Value> {
        self.call(
            Route::Bulk,
            "getTransaction",
            json!([sig, {"commitment": "finalized", "encoding": "base64", "maxSupportedTransactionVersion": 0}]),
        )
        .await
    }
}
