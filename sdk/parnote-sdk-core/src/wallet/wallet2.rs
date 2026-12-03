// SPDX-License-Identifier: MIT OR Apache-2.0
//! `wallet2`-backed [`CryptoNoteChainWallet`] for `zephyr:ZPH` over stock
//! `zephyrd` and `zephyr-wallet-rpc` JSON-RPC (wire schemas of KS2 Section 9).
//!
//! Scanning and sweeping stay delegated to `wallet2`, which handles
//! `tx_extra` tag `0x04` correctly; the SDK adds the Section 9.5 key checks
//! before every `generate_from_keys` and takes every chain fact from the
//! daemon (`/get_transactions`), never from the view-only wallet.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::cell::Cell;

use serde_json::{Value, json};

use crate::{
    crypto::ed25519::scalar_canonical,
    error::{Result, err},
    hex,
    platform::HttpTransport,
    wallet::{
        CryptoNoteChainWallet, LockCheckRequest, LockReceipt, LockVerdict, SplitAddress, SweepReceipt, SweepRequest,
        lock::{collect_facts, verdict},
    },
};

/// Endpoints of one target chain.
#[derive(Clone, Debug)]
pub struct Wallet2Config {
    pub daemon_url: String,
    /// The user's own wallet (lock sends, receive address).
    pub wallet_rpc_url: String,
    /// A separate `wallet-rpc` used only for ephemeral split wallets.
    pub ephemeral_wallet_rpc_url: String,
    /// Exact wire asset tag, case-sensitive (`"ZPH"`).
    pub asset_type: String,
}

/// The implementation.
#[derive(Debug)]
pub struct Wallet2<T> {
    http: T,
    cfg: Wallet2Config,
    seq: Cell<u64>,
}

fn le_hex(s: &curve25519_dalek::scalar::Scalar) -> String {
    hex::encode(s.as_bytes())
}

impl<T: HttpTransport> Wallet2<T> {
    pub fn new(http: T, cfg: Wallet2Config) -> Self {
        Wallet2 { http, cfg, seq: Cell::new(0) }
    }

    async fn post(&self, url: &str, body: Value) -> Result<Value> {
        let r = self
            .http
            .post(url, &serde_json::to_vec(&body).expect("json"))
            .await
            .map_err(|e| err!(Wallet, "{url}: {e:?}"))?;
        if r.status != 200 {
            return Err(err!(Wallet, "{url}: HTTP {}", r.status));
        }
        serde_json::from_slice(&r.body).map_err(|e| err!(Wallet, "{url}: {e}"))
    }

    async fn rpc(&self, base: &str, method: &str, params: Value) -> Result<Value> {
        self.seq.set(self.seq.get() + 1);
        let v = self
            .post(
                &alloc::format!("{base}/json_rpc"),
                json!({"jsonrpc": "2.0", "id": self.seq.get(), "method": method, "params": params}),
            )
            .await?;
        if let Some(e) = v.get("error") {
            return Err(err!(Wallet, "{method}: {e}"));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    fn eph_name(&self, kind: &str) -> String {
        self.seq.set(self.seq.get() + 1);
        alloc::format!("parnote-{kind}-{}", self.seq.get())
    }

    async fn daemon_txs(&self, hashes: &[String]) -> Result<Vec<Value>> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let v = self
            .post(
                &alloc::format!("{}/get_transactions", self.cfg.daemon_url),
                json!({"txs_hashes": hashes, "decode_as_json": true}),
            )
            .await?;
        Ok(v.get("txs").and_then(Value::as_array).cloned().unwrap_or_default())
    }
}

impl<T: HttpTransport> CryptoNoteChainWallet for Wallet2<T> {
    async fn get_chain_tip(&self) -> Result<u64> {
        let v = self.rpc(&self.cfg.daemon_url, "get_info", json!({})).await?;
        v.get("height").and_then(Value::as_u64).ok_or_else(|| err!(Wallet, "get_info without height"))
    }

    async fn is_chain_paused(&self) -> Result<bool> {
        let v = self.rpc(&self.cfg.daemon_url, "get_info", json!({})).await?;
        let synced = v.get("synchronized").and_then(Value::as_bool).unwrap_or(false);
        let busy = v.get("busy_syncing").and_then(Value::as_bool).unwrap_or(true);
        let offline = v.get("offline").and_then(Value::as_bool).unwrap_or(true);
        Ok(!synced || busy || offline || v.get("status").and_then(Value::as_str) != Some("OK"))
    }

    async fn get_receive_address(&self) -> Result<String> {
        let v = self.rpc(&self.cfg.wallet_rpc_url, "get_address", json!({"account_index": 0})).await?;
        v.get("address").and_then(Value::as_str).map(String::from).ok_or_else(|| err!(Wallet, "no address"))
    }

    async fn estimate_fee(&self, _amount: u64) -> Result<u64> {
        let v = self.rpc(&self.cfg.daemon_url, "get_fee_estimate", json!({})).await?;
        let per_byte = v.get("fee").and_then(Value::as_u64).ok_or_else(|| err!(Wallet, "no fee estimate"))?;
        // A 2-input, 2-output CLSAG transaction is about 1.5 kB.
        Ok(per_byte.saturating_mul(1_600))
    }

    async fn send_to_split_address(&self, split: &SplitAddress, amount: u64) -> Result<LockReceipt> {
        let d = crate::wallet::cryptonote::StdAddress::decode(&split.address)?;
        if d.spend != split.spend || d.view != split.view {
            return Err(err!(Wallet, "split address does not encode (S, V)"));
        }
        let v = self
            .rpc(
                &self.cfg.wallet_rpc_url,
                "transfer",
                json!({
                    "destinations": [{"amount": amount, "address": split.address}],
                    "source_asset": self.cfg.asset_type,
                    "destination_asset": self.cfg.asset_type,
                    "account_index": 0,
                    "priority": 0,
                    "unlock_time": 0,
                    "get_tx_key": false
                }),
            )
            .await?;
        Ok(LockReceipt {
            tx_hash: v.get("tx_hash").and_then(Value::as_str).ok_or_else(|| err!(Wallet, "no tx_hash"))?.to_string(),
            fee: v.get("fee").and_then(Value::as_u64).unwrap_or(0),
        })
    }

    async fn check_lock_output(&self, req: &LockCheckRequest) -> Result<LockVerdict> {
        req.split.check(&req.view_key, None)?;
        let eph = &self.cfg.ephemeral_wallet_rpc_url;
        let name = self.eph_name("view");
        self.rpc(
            eph,
            "generate_from_keys",
            json!({
                "filename": name, "address": req.split.address, "viewkey": le_hex(&req.view_key),
                "restore_height": req.zeph_height_hint.saturating_sub(crate::consts::SDK_HINT_RESCAN_MARGIN),
                "password": "", "autosave_current": false
            }),
        )
        .await?;
        let result = async {
            self.rpc(eph, "refresh", json!({})).await?;
            let inc = self.rpc(eph, "incoming_transfers", json!({"transfer_type": "all", "account_index": 0})).await?;
            let incoming = inc.get("transfers").and_then(Value::as_array).cloned().unwrap_or_default();
            let mut hashes: Vec<String> =
                incoming.iter().filter_map(|o| o.get("tx_hash").and_then(Value::as_str).map(String::from)).collect();
            // Mempool entries: wallet2 lists them in get_transfers "pool" (item 9 input).
            let pool = self.rpc(eph, "get_transfers", json!({"in": true, "pool": true, "account_index": 0})).await?;
            let pool_entries = pool.get("pool").and_then(Value::as_array).cloned().unwrap_or_default();
            hashes.sort();
            hashes.dedup();
            let txs = self.daemon_txs(&hashes).await?;
            let facts = collect_facts(&incoming, &txs)?;
            let v = verdict(&facts, &self.cfg.asset_type, req.target_amount, req.target_min_conf, req.bound.as_ref());
            if v == LockVerdict::NotFound
                && let Some(p) = pool_entries.iter().find(|p| {
                    p.get("asset_type").and_then(Value::as_str) == Some(self.cfg.asset_type.as_str())
                        && p.get("amount").and_then(Value::as_u64).is_some_and(|a| a >= req.target_amount)
                        && p.get("double_spend_seen").and_then(Value::as_bool) == Some(false)
                })
            {
                return Ok(LockVerdict::Pending {
                    tx_hash: p.get("txid").and_then(Value::as_str).unwrap_or("").to_string(),
                    confirmations: 0,
                });
            }
            Ok(v)
        }
        .await;
        let _ = self.rpc(eph, "close_wallet", json!({"autosave_current": false})).await;
        result
    }

    async fn sweep_split_output(&self, req: &SweepRequest) -> Result<SweepReceipt> {
        if !scalar_canonical(req.spend_key.as_bytes()) {
            return Err(err!(Crypto, "spend key is zero or not canonical"));
        }
        req.split.check(&req.view_key, Some(&req.spend_key))?;
        let eph = &self.cfg.ephemeral_wallet_rpc_url;
        let name = self.eph_name("sweep");
        self.rpc(
            eph,
            "generate_from_keys",
            json!({
                "filename": name, "address": req.split.address, "spendkey": le_hex(&req.spend_key),
                "viewkey": le_hex(&req.view_key), "restore_height": req.restore_height,
                "password": "", "autosave_current": false
            }),
        )
        .await?;
        let result = async {
            self.rpc(eph, "refresh", json!({})).await?;
            let v = self
                .rpc(
                    eph,
                    "sweep_all",
                    json!({"address": req.destination, "asset_type": req.asset_type, "account_index": 0}),
                )
                .await?;
            let tx_hashes: Vec<String> = v
                .get("tx_hash_list")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            if tx_hashes.is_empty() {
                return Err(err!(Wallet, "sweep_all produced no transaction"));
            }
            let sum = |k: &str| {
                v.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_u64).sum()).unwrap_or(0)
            };
            self.rpc(eph, "refresh", json!({})).await?;
            let bal = self.rpc(eph, "get_balance", json!({"account_index": 0, "all_assets": true})).await?;
            let remaining: u64 = bal
                .get("balances")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter(|b| b.get("asset_type").and_then(Value::as_str) == Some(req.asset_type.as_str()))
                        .filter_map(|b| b.get("balance").and_then(Value::as_u64))
                        .sum()
                })
                .unwrap_or_else(|| bal.get("balance").and_then(Value::as_u64).unwrap_or(u64::MAX));
            if remaining != 0 {
                return Err(err!(Wallet, "split wallet balance is {remaining} after sweep_all"));
            }
            Ok(SweepReceipt { tx_hashes, amount: sum("amount_list"), fee: sum("fee_list") })
        }
        .await;
        let _ = self.rpc(eph, "close_wallet", json!({"autosave_current": false})).await;
        result
    }
}
