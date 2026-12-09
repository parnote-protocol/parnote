// SPDX-License-Identifier: AGPL-3.0-or-later
//! Tests of the embedded Zephyr backend over an in-memory chain that serves
//! real block and transaction blobs, the RingCT output distribution and
//! ring members (the shape of zephyr-rs's own wallet RPC parity harness).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use parnote_sdk_core::wallet::cryptonote::{StdAddress, ZEPHYR_STD_PREFIX};
use zephyr_crypto::pedersen::{CommitmentOpening, zero_commitment};
use zephyr_crypto::{derive_public_key, derive_view_tag, from_hex, key_derivation};
use zephyr_oracle::PricingRecord;
use zephyr_primitives::types::{Block, BlockHeader, TransactionPrefix, TxIn, TxOut};
use zephyr_primitives::{COIN, pricing_record_size};
use zephyr_wallet_rpc::daemon::{
    BlockAssetTypeOutputIndices, BlockCompleteEntry, BlockOutputIndices, BlocksResponse, DaemonInfo, DaemonTransaction,
    FeeEstimate, OutputDistribution, OutputKey, OutputQuery, SendRawTransactionResponse, TxOutputIndices,
};

use super::*;
use crate::zephyr_daemon::{PoolTx, TxFact};

const HF: u8 = 11;
const DECOY_BLOCKS: u64 = 600;
const CHAIN_BLOCKS: u64 = 100;
const FUNDED_INDEX: u64 = 100;
const FUNDING: u64 = 50 * COIN;

fn honest_fee() -> FeeEstimate {
    FeeEstimate { fee: 20_000, quantization_mask: 10_000, fees: vec![20_000, 80_000, 320_000, 4_000_000] }
}

fn secret(seed: u64) -> SecretKey {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&seed.to_le_bytes());
    b[8] = 1;
    SecretKey(b)
}

fn pricing_record() -> PricingRecord {
    PricingRecord {
        spot: 2_500_000_000_000,
        moving_average: 2_400_000_000_000,
        stable: 400_000_000_000,
        stable_ma: 410_000_000_000,
        reserve: 1_300_000_000_000,
        reserve_ma: 1_250_000_000_000,
        reserve_ratio: 5_000_000_000_000,
        reserve_ratio_ma: 5_000_000_000_000,
        yield_price: 1_050_000_000_000,
        timestamp: 1_700_000_000,
        signature: [0u8; 64],
    }
}

#[derive(Clone, Copy)]
struct Member {
    global: u64,
    key: PublicKey,
    commitment: PublicKey,
}

type ChainBlock = (Vec<u8>, Vec<Vec<u8>>, BlockOutputIndices, BlockAssetTypeOutputIndices);

/// One in-memory Zephyr chain (Node A and Node B may share one or differ).
struct Chain {
    blocks: Vec<ChainBlock>,
    ids: Vec<[u8; 32]>,
    outputs: HashMap<Asset, Vec<Member>>,
    by_global: HashMap<u64, Member>,
    next_global: u64,
    pool: Vec<Transaction>,
    mined: HashMap<String, (u64, Vec<u8>)>,
    /// What `get_fee_estimate` answers (a hostile node inflates it).
    fee: FeeEstimate,
    /// `gettransactions` blobs served instead of the real ones, by txid (a
    /// hostile node).
    facts_override: HashMap<String, Vec<u8>>,
}

impl Chain {
    fn new(wallet: &Address) -> Self {
        let mut c = Chain {
            blocks: Vec::new(),
            ids: Vec::new(),
            outputs: HashMap::new(),
            by_global: HashMap::new(),
            next_global: 0,
            pool: Vec::new(),
            mined: HashMap::new(),
            fee: honest_fee(),
            facts_override: HashMap::new(),
        };
        for (ordinal, asset) in Asset::ALL.iter().enumerate() {
            let mut list = Vec::new();
            for index in 0..DECOY_BLOCKS * 2 {
                let m = Member {
                    global: c.next_global,
                    key: public_key_from_secret(&secret(20_000 + index * 8 + ordinal as u64)),
                    commitment: CommitmentOpening::new(secret(index + 5), index).commitment(),
                };
                c.by_global.insert(m.global, m);
                c.next_global += 1;
                list.push(m);
            }
            c.outputs.insert(*asset, list);
        }
        // Genesis, then a funding block paying every asset to the wallet.
        c.push_block(0, Vec::new(), Vec::new());
        let tx_secret = secret(777);
        let derivation = key_derivation(&wallet.view, &tx_secret).unwrap();
        let vout = Asset::ALL
            .iter()
            .enumerate()
            .map(|(i, a)| TxOut {
                amount: FUNDING,
                target: TxOutTarget::TaggedKey {
                    key: derive_public_key(&derivation, i as u64, &wallet.spend).unwrap().0,
                    asset_type: a.ticker().as_bytes().to_vec(),
                    view_tag: derive_view_tag(&derivation, i as u64).0,
                },
            })
            .collect();
        let mut extra = vec![0x01];
        extra.extend_from_slice(&public_key_from_secret(&tx_secret).0);
        c.push_block(1, vout, extra);
        for h in 2..CHAIN_BLOCKS {
            c.push_block(h, Vec::new(), Vec::new());
        }
        c
    }

    fn miner_tx(height: u64, vout: Vec<TxOut>, extra: Vec<u8>) -> Transaction {
        let mut extra = extra;
        if extra.is_empty() {
            extra.push(0x01);
            extra.extend_from_slice(&public_key_from_secret(&secret(90_000 + height)).0);
        }
        Transaction {
            prefix: TransactionPrefix {
                version: 2,
                unlock_time: height + 60,
                vin: vec![TxIn::Gen { height }],
                vout,
                extra,
                pricing_record_height: 0,
                amount_burnt: 0,
                amount_minted: 0,
            },
            signatures: Vec::new(),
            rct_base: vec![0],
            rct_prunable: Vec::new(),
        }
    }

    fn index_outputs(&mut self, tx: &Transaction, funding: bool) -> (Vec<u64>, Vec<u64>) {
        let commitments: Vec<PublicKey> = match tx.rct() {
            Ok(rct) if !rct.base.out_pk.is_empty() => rct.base.out_pk.iter().map(|k| PublicKey(*k)).collect(),
            _ => tx.prefix.vout.iter().map(|o| zero_commitment(o.amount)).collect(),
        };
        let (mut global, mut per_asset) = (Vec::new(), Vec::new());
        for (o, commitment) in tx.prefix.vout.iter().zip(commitments) {
            let TxOutTarget::TaggedKey { key, asset_type, .. } = &o.target else { continue };
            let asset = Asset::parse_any(std::str::from_utf8(asset_type).unwrap()).unwrap();
            let list = self.outputs.get_mut(&asset).unwrap();
            let (asset_index, m) = if funding {
                let slot = &mut list[FUNDED_INDEX as usize];
                slot.key = PublicKey(*key);
                slot.commitment = commitment;
                (FUNDED_INDEX, *slot)
            } else {
                let m = Member { global: self.next_global, key: PublicKey(*key), commitment };
                self.next_global += 1;
                list.push(m);
                (list.len() as u64 - 1, m)
            };
            self.by_global.insert(m.global, m);
            global.push(m.global);
            per_asset.push(asset_index);
        }
        (global, per_asset)
    }

    fn push_block(&mut self, height: u64, vout: Vec<TxOut>, extra: Vec<u8>) {
        self.push_block_with(height, Self::miner_tx(height, vout, extra), Vec::new());
    }

    fn push_block_with(&mut self, height: u64, miner_tx: Transaction, txs: Vec<Transaction>) {
        let funding = height == 1;
        let mut global = BlockOutputIndices::default();
        let mut per_asset = BlockAssetTypeOutputIndices::default();
        let (g, a) = self.index_outputs(&miner_tx, funding);
        global.indices.push(TxOutputIndices { indices: g });
        per_asset.indices.push(TxOutputIndices { indices: a });
        for tx in &txs {
            let (g, a) = self.index_outputs(tx, false);
            global.indices.push(TxOutputIndices { indices: g });
            per_asset.indices.push(TxOutputIndices { indices: a });
            self.mined.insert(to_hex(&tx.hash()), (height, tx.to_bytes()));
        }
        let block = Block {
            header: BlockHeader {
                major_version: HF,
                minor_version: HF,
                timestamp: 1_700_000_000 + height * 120,
                prev_id: self.ids.last().copied().unwrap_or([0u8; 32]),
                nonce: 0,
                pricing_record: vec![0u8; pricing_record_size(HF)],
            },
            miner_tx,
            tx_hashes: txs.iter().map(Transaction::hash).collect(),
        };
        self.ids.push(block.id());
        self.blocks.push((block.to_bytes(), txs.iter().map(Transaction::to_bytes).collect(), global, per_asset));
    }

    /// Mines the pool into one block, then `more` empty blocks.
    fn mine(&mut self, more: u64) {
        let h = self.ids.len() as u64;
        let txs = std::mem::take(&mut self.pool);
        self.push_block_with(h, Self::miner_tx(h, Vec::new(), Vec::new()), txs);
        for _ in 0..more {
            let h = self.ids.len() as u64;
            self.push_block(h, Vec::new(), Vec::new());
        }
    }

    fn rings(&self, tx: &Transaction) -> Vec<Vec<[PublicKey; 2]>> {
        tx.prefix
            .vin
            .iter()
            .map(|input| {
                let TxIn::Key { key_offsets, .. } = input else { panic!("key input") };
                let mut absolute = 0;
                key_offsets
                    .iter()
                    .map(|o| {
                        absolute += o;
                        let m = self.by_global[&absolute];
                        [m.key, m.commitment]
                    })
                    .collect()
            })
            .collect()
    }
}

/// One node over a shared chain, counting every call.
struct Node(Arc<Mutex<Chain>>, Arc<AtomicUsize>);

impl Node {
    fn c(&self) -> MutexGuard<'_, Chain> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.lock().unwrap()
    }
}

impl Daemon for Node {
    fn get_info(&self) -> Result<DaemonInfo, DaemonError> {
        let c = self.c();
        Ok(DaemonInfo {
            height: c.ids.len() as u64,
            adjusted_time: 1_700_000_000 + c.ids.len() as u64 * 120,
            ..DaemonInfo::default()
        })
    }
    fn hard_fork_version(&self) -> Result<u8, DaemonError> {
        drop(self.c());
        Ok(HF)
    }
    fn fee_estimate(&self) -> Result<FeeEstimate, DaemonError> {
        Ok(self.c().fee.clone())
    }
    fn block_hash(&self, height: u64) -> Result<[u8; 32], DaemonError> {
        self.c().ids.get(height as usize).copied().ok_or(DaemonError::HttpStatus(404))
    }
    fn get_blocks(&self, block_ids: Vec<[u8; 32]>, _start: u64) -> Result<BlocksResponse, DaemonError> {
        let c = self.c();
        let start = block_ids.iter().find_map(|id| c.ids.iter().position(|k| k == id)).unwrap_or(0);
        let end = (start + 40).min(c.blocks.len());
        let slice = &c.blocks[start..end];
        Ok(BlocksResponse {
            blocks: slice
                .iter()
                .map(|(b, txs, _, _)| BlockCompleteEntry {
                    pruned: false,
                    block: b.clone(),
                    block_weight: 0,
                    txs: txs.clone(),
                })
                .collect(),
            start_height: start as u64,
            current_height: c.blocks.len() as u64,
            output_indices: slice.iter().map(|e| e.2.clone()).collect(),
            asset_type_output_indices: slice.iter().map(|e| e.3.clone()).collect(),
            daemon_time: 0,
        })
    }
    fn get_hashes(&self, _ids: Vec<[u8; 32]>, start: u64) -> Result<(Vec<[u8; 32]>, u64), DaemonError> {
        let c = self.c();
        Ok((c.ids[start as usize..].to_vec(), start))
    }
    fn output_distribution(&self, asset: &str, _from: u64) -> Result<OutputDistribution, DaemonError> {
        let c = self.c();
        let total = c.outputs[&Asset::parse_any(asset).unwrap()].len() as u64;
        let per = total / DECOY_BLOCKS;
        let mut distribution = vec![per; DECOY_BLOCKS as usize];
        *distribution.last_mut().unwrap() += total - per * DECOY_BLOCKS;
        Ok(OutputDistribution {
            amount: 0,
            start_height: 0,
            distribution,
            base: 0,
            num_spendable_global_outs: c.next_global,
        })
    }
    fn get_outs(&self, asset: &str, outputs: &[OutputQuery]) -> Result<Vec<OutputKey>, DaemonError> {
        let c = self.c();
        let list = &c.outputs[&Asset::parse_any(asset).unwrap()];
        Ok(outputs
            .iter()
            .map(|q| {
                let m = list[q.index as usize];
                OutputKey {
                    key: m.key.0,
                    mask: m.commitment.0,
                    unlocked: true,
                    height: 1,
                    txid: [0; 32],
                    output_id: m.global,
                }
            })
            .collect())
    }
    fn pricing_record(&self, _height: u64) -> Result<(PricingRecord, u8), DaemonError> {
        drop(self.c());
        Ok((pricing_record(), HF))
    }
    fn circulating_supply(&self) -> Result<Vec<(String, u64)>, DaemonError> {
        drop(self.c());
        Ok(vec![("ZSD".into(), 1_000_000 * COIN)])
    }
    fn pricing_record_history(&self) -> Result<Vec<PricingRecord>, DaemonError> {
        drop(self.c());
        Ok(vec![pricing_record(); 720])
    }
    fn send_raw_transaction(&self, tx_hex: &str, _relay: bool) -> Result<SendRawTransactionResponse, DaemonError> {
        let mut c = self.c();
        let tx = Transaction::from_bytes(&from_hex(tx_hex).unwrap()).unwrap();
        let h = to_hex(&tx.hash());
        if c.mined.contains_key(&h) || c.pool.iter().any(|p| to_hex(&p.hash()) == h) {
            return Err(DaemonError::Status { status: "Failed".into(), reason: "already known".into() });
        }
        c.pool.push(tx);
        Ok(SendRawTransactionResponse { status: "OK".into(), ..SendRawTransactionResponse::default() })
    }
    fn get_transactions(&self, txids: &[String]) -> Result<Vec<DaemonTransaction>, DaemonError> {
        Ok(self
            .tx_facts(txids)?
            .into_iter()
            .map(|f| DaemonTransaction {
                as_hex: to_hex(&f.blob),
                tx_hash: f.tx_hash,
                in_pool: f.in_pool,
                block_height: f.block_height,
            })
            .collect())
    }
}

impl ChainFacts for Node {
    fn tx_facts(&self, txids: &[String]) -> Result<Vec<TxFact>, DaemonError> {
        let c = self.c();
        let mut out = Vec::new();
        for id in txids {
            if let Some((h, blob)) = c.mined.get(id) {
                out.push(TxFact {
                    tx_hash: id.clone(),
                    in_pool: false,
                    block_height: *h,
                    double_spend_seen: Some(false),
                    blob: c.facts_override.get(id).unwrap_or(blob).clone(),
                });
            } else if let Some(p) = c.pool.iter().find(|p| &to_hex(&p.hash()) == id) {
                out.push(TxFact {
                    tx_hash: id.clone(),
                    in_pool: true,
                    block_height: 0,
                    double_spend_seen: Some(false),
                    blob: p.to_bytes(),
                });
            }
        }
        Ok(out)
    }
    fn pool(&self) -> Result<Vec<PoolTx>, DaemonError> {
        let c = self.c();
        Ok(c.pool
            .iter()
            .map(|t| PoolTx { tx_hash: to_hex(&t.hash()), blob: t.to_bytes(), double_spend_seen: Some(false) })
            .collect())
    }
}

const SEED: [u8; 64] = [7u8; 64];

struct Harness {
    chain: Arc<Mutex<Chain>>,
    calls: Arc<AtomicUsize>,
    tor_up: Arc<AtomicBool>,
    backend: EmbeddedZephyrBackend,
    _dir: tempfile::TempDir,
}

impl Harness {
    fn new() -> Self {
        let keys = derive_keys(&SEED);
        let chain = Arc::new(Mutex::new(Chain::new(&primary_address(&keys))));
        Self::over(chain.clone(), chain)
    }

    /// Node A on `a`, Node B on `b`.
    fn over(a: Arc<Mutex<Chain>>, b: Arc<Mutex<Chain>>) -> Self {
        let calls = Arc::new(AtomicUsize::new(0));
        let tor_up = Arc::new(AtomicBool::new(true));
        let up = tor_up.clone();
        let gate: Gate =
            Arc::new(move || if up.load(Ordering::SeqCst) { Ok(()) } else { Err(BackendError::new("E_TOR_DOWN")) });
        let dual = DualDaemon::new(Arc::new(Node(a.clone(), calls.clone())), Arc::new(Node(b, calls.clone())), 2);
        let dir = tempfile::tempdir().unwrap();
        let backend = EmbeddedZephyrBackend::new(dual, gate, dir.path().join("zephyr"), 0, 2).unwrap();
        backend.unlock(&SEED);
        Harness { chain: a, calls, tor_up, backend, _dir: dir }
    }

    fn mine(&self, more: u64) {
        self.chain.lock().unwrap().mine(more);
    }
}

/// A split address `(S, v)` with its spend secret `s`.
fn split(seed: u8) -> (SplitAddress, Scalar, Scalar) {
    let s = Scalar::from_bytes_mod_order([seed; 32]);
    let v = Scalar::from_bytes_mod_order([seed.wrapping_add(1); 32]);
    let spend = (ED25519_BASEPOINT_TABLE * &s).compress().to_bytes();
    (SplitAddress::new(spend, &v).unwrap(), s, v)
}

fn lock_req(sp: &SplitAddress, v: Scalar, asset: &str, amount: u64, hint: u64) -> LockCheckRequest {
    LockCheckRequest {
        split: sp.clone(),
        view_key: v,
        asset_type: asset.into(),
        target_amount: amount,
        target_min_conf: 10,
        zeph_height_hint: hint,
        bound: None,
    }
}

#[test]
fn keys_are_derived_from_the_seed_and_match_the_sdk_address_format() {
    let k = derive_keys(&SEED);
    let k2 = derive_keys(&SEED);
    assert_eq!(k.spend_public, k2.spend_public);
    assert_eq!(k.view_secret, k2.view_secret);
    // The view key is Hs(spend), as in every CryptoNote wallet.
    assert_eq!(k.view_secret, hash_to_scalar(&k.spend_secret.as_ref().unwrap().0));
    assert_ne!(derive_keys(&[8u8; 64]).spend_public, k.spend_public);
    // The address is a standard address under the SDK's Zephyr prefix.
    let a = primary_address(&k).encode();
    let d = StdAddress::decode(&a).unwrap();
    assert_eq!((d.prefix, d.spend, d.view), (ZEPHYR_STD_PREFIX, k.spend_public.0, primary_address(&k).view.0));
    // Debug never prints a secret.
    assert!(!format!("{k:?}").contains(&to_hex(&k.view_secret.0)));
}

#[test]
fn balances_cover_all_four_assets() {
    let h = Harness::new();
    let b = h.backend.balances().unwrap();
    assert_eq!(b.len(), 4);
    for a in ZEPHYR_ASSETS {
        assert_eq!(b[a], FUNDING, "{a}");
    }
    assert_eq!(h.backend.chain_tip().unwrap(), CHAIN_BLOCKS);
    assert!(!h.backend.chain_paused("ZPH").unwrap());
    assert!(h.backend.chain_paused("XMR").is_err());
    assert_eq!(h.backend.receive_address().unwrap(), primary_address(&derive_keys(&SEED)).encode());
    // The wallet state is private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(h.backend.dir.join(WALLET_FILE)).unwrap().permissions().mode();
        assert_eq!(m & 0o077, 0, "{m:o}");
        let d = std::fs::metadata(&h.backend.dir).unwrap().permissions().mode();
        assert_eq!(d & 0o777, 0o700, "{d:o}");
    }
}

#[test]
fn locked_wallet_refuses_and_unlock_restores() {
    let h = Harness::new();
    h.backend.lock();
    assert_eq!(h.backend.balances().unwrap_err().0, "wallet_locked");
    assert_eq!(h.backend.receive_address().unwrap_err().0, "wallet_locked");
    let (sp, _, _) = split(3);
    assert_eq!(h.backend.build_lock("ZPH", &sp, COIN).unwrap_err().0, "wallet_locked");
    h.backend.unlock(&SEED);
    assert_eq!(h.backend.balances().unwrap()["ZRS"], FUNDING);
}

#[test]
fn tor_down_fails_closed_before_any_daemon_call() {
    let h = Harness::new();
    h.tor_up.store(false, Ordering::SeqCst);
    let (sp, s, v) = split(5);
    let tor = |r: Result<(), BackendError>| assert_eq!(r.unwrap_err().0, "E_TOR_DOWN");
    tor(h.backend.balances().map(drop));
    tor(h.backend.chain_tip().map(drop));
    tor(h.backend.chain_paused("ZPH").map(drop));
    tor(h.backend.estimate_fee("ZPH", 1).map(drop));
    tor(h.backend.build_lock("ZPH", &sp, COIN).map(drop));
    tor(h.backend.lock_output("ZPH", &sp, COIN).map(drop));
    tor(h.backend.check_lock(&lock_req(&sp, v, "ZPH", COIN, 1)).map(drop));
    tor(h.backend.tx_confirmations(&"ab".repeat(32)).map(drop));
    let built = BuiltLock { tx_hash: "00".repeat(32), tx_metadata: vec![1, 2], fee: 0 };
    tor(h.backend.relay_lock("ZPH", &built).map(drop));
    let sweep = SweepRequest {
        split: sp.clone(),
        spend_key: s,
        view_key: v,
        asset_type: "ZPH".into(),
        restore_height: 1,
        destination: h.backend.receive_address().unwrap(),
    };
    tor(h.backend.sweep_output(&sweep).map(drop));
    assert_eq!(h.calls.load(Ordering::SeqCst), 0, "no daemon was asked while Tor is down");
    assert!(h.backend.locks().unwrap().is_empty());
}

#[test]
fn lock_is_self_verified_relayed_once_confirmed_and_swept() {
    let h = Harness::new();
    let (sp, s, v) = split(11);
    let amount = 7 * COIN;
    assert_eq!(h.backend.own_outgoing("ZSD", &sp).unwrap(), OwnOutgoing::NotFound);
    assert_eq!(h.backend.check_lock(&lock_req(&sp, v, "ZSD", amount, CHAIN_BLOCKS)).unwrap(), LockVerdict::NotFound);

    // Phase 1: built, verified, recorded, not relayed.
    let built = h.backend.build_lock("ZSD", &sp, amount).unwrap().unwrap();
    assert!(h.chain.lock().unwrap().pool.is_empty(), "build_lock never relays");
    assert_eq!(h.backend.own_outgoing("ZSD", &sp).unwrap(), OwnOutgoing::Found { tx_hash: built.tx_hash.clone() });
    let tx = Transaction::from_bytes(&built.tx_metadata).unwrap();
    assert_eq!(to_hex(&tx.hash()), built.tx_hash);
    assert_eq!(tx.prefix.unlock_time, 0);
    // Independent RingCT verification over the rings the chain resolves.
    let rings = h.chain.lock().unwrap().rings(&tx);
    zephyr_wallet::verify_transaction(&tx, &rings, None).unwrap();
    // Exactly one output pays the split address, in ZSD.
    let scanner = WalletScanner::new(ZEPHYR_NETWORK, PublicKey(sp.spend), SecretKey(v.to_bytes()), &[]);
    let owned = scanner.scan_transaction(&ScannableTransaction::from_transaction(&tx).unwrap(), 0).unwrap();
    assert_eq!(owned.len(), 1);
    assert_eq!((owned[0].asset, owned[0].amount), (Asset::Zsd, amount));
    // One lock per split address, ever.
    assert_eq!(h.backend.build_lock("ZSD", &sp, amount).unwrap_err().0, "lock_already_built");

    // Phase 2: relayed (idempotent), pending in the pool.
    let r = h.backend.relay_lock("ZSD", &built).unwrap();
    assert_eq!((r.tx_hash.as_str(), r.fee), (built.tx_hash.as_str(), built.fee));
    assert_eq!(h.backend.relay_lock("ZSD", &built).unwrap().tx_hash, built.tx_hash);
    assert_eq!(h.chain.lock().unwrap().pool.len(), 1);
    assert_eq!(h.backend.tx_confirmations(&built.tx_hash).unwrap(), Some(0));
    assert!(matches!(
        h.backend.check_lock(&lock_req(&sp, v, "ZSD", amount, CHAIN_BLOCKS)).unwrap(),
        LockVerdict::Pending { confirmations: 0, .. }
    ));
    let mut tampered = built.clone();
    tampered.tx_hash = "11".repeat(32);
    assert_eq!(h.backend.relay_lock("ZSD", &tampered).unwrap_err().0, "lock_blob_hash_mismatch");

    // Mined and buried: confirmed with the exact amount; any other asset is rejected.
    let lock_height = h.chain.lock().unwrap().ids.len() as u64;
    h.mine(10);
    assert_eq!(h.backend.tx_confirmations(&built.tx_hash).unwrap(), Some(11));
    match h.backend.check_lock(&lock_req(&sp, v, "ZSD", amount, lock_height)).unwrap() {
        LockVerdict::Confirmed { tx_hash, amount: a, output_key } => {
            assert_eq!((tx_hash, a, output_key), (built.tx_hash.clone(), amount, to_hex(&owned[0].public_key.0)));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        h.backend.check_lock(&lock_req(&sp, v, "ZPH", amount, lock_height)).unwrap(),
        LockVerdict::Rejected { .. }
    ));
    assert!(matches!(
        h.backend.check_lock(&lock_req(&sp, v, "ZSD", amount + 1, lock_height)).unwrap(),
        LockVerdict::Rejected { .. }
    ));

    // The wallet paid the lock and its fee in ZSD.
    let bal = h.backend.balances().unwrap();
    assert_eq!(bal["ZSD"], FUNDING - amount - built.fee);
    assert_eq!(bal["ZPH"], FUNDING);

    // Ephemeral split-key sweep of the whole output to the wallet.
    let dest = h.backend.receive_address().unwrap();
    let req = SweepRequest {
        split: sp.clone(),
        spend_key: s,
        view_key: v,
        asset_type: "ZSD".into(),
        restore_height: lock_height,
        destination: dest.clone(),
    };
    let sw = h.backend.sweep_output(&req).unwrap();
    assert_eq!(sw.tx_hashes.len(), 1);
    assert_eq!(sw.amount + sw.fee, amount, "everything moves: amount plus fee is the locked output");
    assert_eq!(sw.remaining_balance, Some(0));
    let sweep_tx = h.chain.lock().unwrap().pool[0].clone();
    let rings = h.chain.lock().unwrap().rings(&sweep_tx);
    zephyr_wallet::verify_transaction(&sweep_tx, &rings, None).unwrap();
    // Idempotent: asked again, the same sweep is reported, nothing new is relayed.
    assert_eq!(h.backend.sweep_output(&req).unwrap().tx_hashes, sw.tx_hashes);
    assert_eq!(h.chain.lock().unwrap().pool.len(), 1);
    // A wrong spend key is refused before any scan.
    let mut bad = req.clone();
    bad.spend_key = Scalar::ONE;
    assert!(h.backend.sweep_output(&bad).is_err());
    // A destination that is not a standard address is refused.
    let mut other = req.clone();
    other.destination = "not-an-address".into();
    assert!(h.backend.sweep_output(&other).is_err());

    h.mine(10);
    assert_eq!(h.backend.sweep_confirmed(&sw.tx_hashes, 10).unwrap(), Some(sw.tx_hashes[0].clone()));
    assert_eq!(h.backend.balances().unwrap()["ZSD"], FUNDING - amount - built.fee + sw.amount);
    assert_eq!(h.backend.locks().unwrap().len(), 1);
}

#[test]
fn lock_output_is_build_then_relay() {
    let h = Harness::new();
    let (sp, _, _) = split(21);
    let r = h.backend.lock_output("ZPH", &sp, 3 * COIN).unwrap();
    assert_eq!(h.chain.lock().unwrap().pool.len(), 1);
    assert_eq!(h.backend.own_outgoing("ZPH", &sp).unwrap(), OwnOutgoing::Found { tx_hash: r.tx_hash });
    assert!(h.backend.lock_output("ZPH", &sp, 3 * COIN).is_err(), "never a second lock");
    assert!(h.backend.build_lock("ZPH", &split(22).0, 0).is_err());
    assert!(h.backend.build_lock("XMR", &split(23).0, COIN).is_err());
    let fee = h.backend.estimate_fee("ZPH", COIN).unwrap();
    assert!(fee > 0 && fee.is_multiple_of(10_000), "{fee}");
}

#[test]
fn diverging_nodes_are_refused() {
    let keys = derive_keys(&SEED);
    let a = Arc::new(Mutex::new(Chain::new(&primary_address(&keys))));
    let b = Arc::new(Mutex::new(Chain::new(&primary_address(&keys))));
    // Node B's chain forks at its tip.
    {
        let mut c = b.lock().unwrap();
        let h = c.ids.len() as u64;
        c.ids.pop();
        c.blocks.pop();
        let mut extra = vec![0x01];
        extra.extend_from_slice(&public_key_from_secret(&secret(424_242)).0);
        c.push_block(h - 1, Vec::new(), extra);
    }
    let h = Harness::over(a.clone(), b);
    let e = h.backend.balances().unwrap_err().0;
    assert!(e.starts_with("E_NODES_DIVERGED"), "{e}");
    assert!(h.backend.chain_tip().unwrap_err().0.starts_with("E_NODES_DIVERGED"));
    // Node B too far behind: diverged as well.
    let c = Arc::new(Mutex::new(Chain::new(&primary_address(&keys))));
    for _ in 0..3 {
        a.lock().unwrap().mine(0);
    }
    let h = Harness::over(a, c);
    assert!(h.backend.chain_tip().unwrap_err().0.starts_with("E_NODES_DIVERGED"));
}

#[test]
fn a_trailing_node_b_bounds_the_scan_instead_of_failing_it() {
    let keys = derive_keys(&SEED);
    let a = Arc::new(Mutex::new(Chain::new(&primary_address(&keys))));
    let b = Arc::new(Mutex::new(Chain::new(&primary_address(&keys))));
    // Node A is one block ahead (the usual lag of two daemons).
    a.lock().unwrap().mine(0);
    let h = Harness::over(a.clone(), b.clone());
    assert_eq!(h.backend.chain_tip().unwrap(), CHAIN_BLOCKS, "the lower height");
    assert_eq!(h.backend.balances().unwrap()["ZPH"], FUNDING);
    // Node B catches up: the next refresh takes the rest.
    b.lock().unwrap().mine(0);
    assert_eq!(h.backend.chain_tip().unwrap(), CHAIN_BLOCKS + 1);
    assert_eq!(h.backend.balances().unwrap()["ZYS"], FUNDING);
}

#[test]
fn tor_gate_of_the_production_backend_is_e_tor_down() {
    use crate::clock::ManualClock;
    use crate::tor::mock::{MockTor, RecordingTls};
    use crate::tor::{NetMonitor, NetPolicy};
    let t = Arc::new(MockTor::default());
    let net = NetMonitor::with_policy(
        Some(t.clone()),
        Arc::new(ManualClock::new(1)),
        NetPolicy::DevnetHttpsOverTor,
        Arc::new(RecordingTls::default()),
    );
    net.start();
    let http = HttpClient::new(net);
    let dir = tempfile::tempdir().unwrap();
    let b = EmbeddedZephyrBackend::over_tor(
        http.clone(),
        "https://zph-dev.parnote.org",
        "https://zph-dev-b.parnote.org",
        2,
        dir.path().join("zephyr"),
        0,
    )
    .unwrap();
    b.unlock(&SEED);
    assert_eq!(b.balances().unwrap_err().0, "E_TOR_DOWN");
    assert_eq!(b.chain_tip().unwrap_err().0, "E_TOR_DOWN");
    assert_eq!(t.connect_count(), 0);
    assert_eq!(http.request_count(), 0);
    // The daemon client itself is refused by the gate too (no bypass).
    let d = TorDaemon::new(http.clone(), "https://zph-dev.parnote.org");
    let e = d.get_info().unwrap_err().to_string();
    assert!(e.contains("E_TOR_DOWN"), "{e}");
    assert_eq!(t.connect_count(), 0);
    // Plaintext to a clear-net host is never routed.
    let d = TorDaemon::new(http, "http://zph-dev.parnote.org:17767");
    assert!(d.get_info().unwrap_err().to_string().contains("plaintext_to_clearnet_host"));
    assert_eq!(t.connect_count(), 0);
}

#[test]
fn tor_daemon_speaks_json_and_epee_over_the_gate() {
    use crate::clock::ManualClock;
    use crate::tor::mock::{MockTor, RecordingTls};
    use crate::tor::{NetMonitor, NetPolicy, RawStatus};
    let t = Arc::new(MockTor::default());
    let net = NetMonitor::with_policy(
        Some(t.clone()),
        Arc::new(ManualClock::new(1)),
        NetPolicy::DevnetHttpsOverTor,
        Arc::new(RecordingTls::default()),
    );
    net.start();
    t.report(RawStatus::Ready);
    let reply = |ct: &str, body: &[u8]| {
        let mut r =
            format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        r.extend_from_slice(body);
        r
    };
    *t.response.lock().unwrap() =
        reply("application/json", br#"{"status":"OK","height":321,"adjusted_time":5,"target_height":0}"#);
    let d = TorDaemon::new(HttpClient::new(net), "https://zph-dev.parnote.org/");
    let i = d.get_info().unwrap();
    assert_eq!((i.height, i.adjusted_time), (321, 5));
    let sent = String::from_utf8_lossy(&t.written.lock().unwrap()[0]).into_owned();
    assert!(sent.starts_with("POST /get_info HTTP/1.1\r\n") && sent.contains("Host: zph-dev.parnote.org"), "{sent}");
    // A non-OK status is an error, never a default.
    *t.response.lock().unwrap() = reply("application/json", br#"{"status":"BUSY","height":321}"#);
    assert!(d.get_info().is_err());
    // An HTTP error status is an error.
    *t.response.lock().unwrap() = b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n".to_vec();
    assert!(matches!(d.get_info().unwrap_err(), DaemonError::HttpStatus(503)));
    // Epee: an empty /get_hashes.bin answer decodes.
    let body = cuprate_epee_encoding::to_bytes(EpeeHashes { status: "OK".into(), start_height: 9 }).unwrap().to_vec();
    *t.response.lock().unwrap() = reply("application/octet-stream", &body);
    assert_eq!(d.get_hashes(Vec::new(), 9).unwrap(), (Vec::new(), 9));
}

/// The shape of a `/get_hashes.bin` answer without hashes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct EpeeHashes {
    status: String,
    start_height: u64,
}
cuprate_epee_encoding::epee_object!(EpeeHashes, status: String, start_height: u64,);

// M3b regression tests.

/// Two identical chains, for Node A and Node B to disagree on one fact.
fn twin_chains() -> (Arc<Mutex<Chain>>, Arc<Mutex<Chain>>) {
    let keys = derive_keys(&SEED);
    let a = Arc::new(Mutex::new(Chain::new(&primary_address(&keys))));
    let b = Arc::new(Mutex::new(Chain::new(&primary_address(&keys))));
    (a, b)
}

/// The byte range of output `i`'s 8-byte encrypted amount in a compact
/// RingCT base (`type || varint(fee) || ecdhInfo[8 * n] || outPk[32 * n]`).
fn ecdh_amount_range(tx: &Transaction, i: usize) -> std::ops::Range<usize> {
    let varint = tx.rct_base[1..].iter().position(|b| b & 0x80 == 0).unwrap() + 1;
    let at = 1 + varint + 8 * i;
    at..at + 8
}

fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while v >= 0x80 {
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
    out
}

/// M3-05: concurrent `build_lock`s neither lose a `locks.json` record nor
/// lock one split twice.
#[test]
fn concurrent_build_locks_never_lose_a_record_or_lock_a_split_twice() {
    let h = Harness::new();
    let (s1, s2, s3) = (split(31).0, split(32).0, split(33).0);
    std::thread::scope(|t| {
        // Two different splits at once (two assets, so two inputs).
        let a = t.spawn(|| h.backend.build_lock("ZPH", &s1, COIN));
        let b = t.spawn(|| h.backend.build_lock("ZSD", &s2, 2 * COIN));
        assert!(a.join().unwrap().unwrap().is_some());
        assert!(b.join().unwrap().unwrap().is_some());
    });
    let results: Vec<_> = std::thread::scope(|t| {
        // Two workers racing on the same split: exactly one lock.
        let x = t.spawn(|| h.backend.build_lock("ZRS", &s3, COIN));
        let y = t.spawn(|| h.backend.build_lock("ZRS", &s3, COIN));
        vec![x.join().unwrap(), y.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1, "{results:?}");
    let refused: Vec<&str> = results.iter().filter_map(|r| r.as_ref().err()).map(|e| e.0.as_str()).collect();
    assert_eq!(refused, ["lock_already_built"]);
    let locks = h.backend.locks().unwrap();
    let mut splits: Vec<&str> = locks.iter().map(|l| l.split.as_str()).collect();
    splits.sort_unstable();
    let mut want = vec![s1.address.as_str(), s2.address.as_str(), s3.address.as_str()];
    want.sort_unstable();
    assert_eq!(splits, want, "every record kept, each split once");
}

/// M3-24: an unreadable `locks.json` is an error, never an empty ledger.
#[cfg(unix)]
#[test]
fn an_unreadable_lock_ledger_fails_closed() {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new();
    let (sp, _, _) = split(34);
    h.backend.build_lock("ZPH", &sp, COIN).unwrap();
    // The directory holding locks.json cannot be searched: `exists()` would
    // say "no file" (an empty ledger and a second lock); `try_exists` errs.
    let dir = h.backend.dir.clone();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let probe = std::fs::metadata(dir.join(LOCKS_FILE));
    let r = h.backend.build_lock("ZPH", &sp, COIN);
    let o = h.backend.own_outgoing("ZPH", &sp);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    if probe.is_ok() {
        // Running as root: permissions do not bind, nothing to show.
        return;
    }
    assert_eq!(r.unwrap_err().0, "locks_unreadable");
    assert_eq!(o.unwrap(), OwnOutgoing::Unknown);
}

/// M3-06: an inflated quantization mask or per-byte fee from a hostile
/// node is refused before `locks.json` is written or anything is relayed.
#[test]
fn inflated_fee_or_mask_is_refused_before_any_record_or_relay() {
    type Make = fn(&mut Chain, &mut Chain);
    let hostile: [(&str, Make, &str); 4] = [
        ("one node's mask", |_, b| b.fee.quantization_mask = 1_000_000_000_000, "E_NODES_DIVERGED"),
        (
            "both nodes' mask",
            |a, b| {
                a.fee.quantization_mask = 1_000_000_000_000;
                b.fee.quantization_mask = 1_000_000_000_000;
            },
            "E_BOUNDS",
        ),
        (
            "a zero mask",
            |a, b| {
                a.fee.quantization_mask = 0;
                b.fee.quantization_mask = 0;
            },
            "E_BOUNDS",
        ),
        ("one node's per-byte fee", |_, b| b.fee.fees = vec![u64::MAX / 4; 4], "safety ceiling"),
    ];
    for (what, make, want) in hostile {
        let (a, b) = twin_chains();
        let h = Harness::over(a.clone(), b.clone());
        // A lock built and mined under honest fees, for the sweep below.
        let (sp, s, v) = split(41);
        let built = h.backend.build_lock("ZPH", &sp, 4 * COIN).unwrap().unwrap();
        let tx = Transaction::from_bytes(&built.tx_metadata).unwrap();
        for c in [&a, &b] {
            c.lock().unwrap().pool.push(tx.clone());
            c.lock().unwrap().mine(10);
        }
        let lock_height = a.lock().unwrap().ids.len() as u64 - 11;
        make(&mut a.lock().unwrap(), &mut b.lock().unwrap());

        let (sp2, _, _) = split(42);
        let e = h.backend.build_lock("ZSD", &sp2, COIN).unwrap_err().0;
        assert!(e.contains(want), "{what}: {e}");
        assert_eq!(h.backend.locks().unwrap().len(), 1, "{what}: no record written");
        assert_eq!(h.backend.own_outgoing("ZSD", &sp2).unwrap(), OwnOutgoing::NotFound, "{what}");
        assert!(h.backend.estimate_fee("ZPH", COIN).is_err(), "{what}");
        let req = SweepRequest {
            split: sp.clone(),
            spend_key: s,
            view_key: v,
            asset_type: "ZPH".into(),
            restore_height: lock_height,
            destination: h.backend.receive_address().unwrap(),
        };
        let e = h.backend.sweep_output(&req).unwrap_err().0;
        assert!(e.contains(want), "{what}: {e}");
        assert!(a.lock().unwrap().pool.is_empty() && b.lock().unwrap().pool.is_empty(), "{what}: nothing relayed");
        assert!(!h.backend.split_path("sweep-relay", &sp.address).exists(), "{what}: no sweep record");
    }
}

/// M3-06: the fee policy of a built transaction, on its own RingCT bytes.
#[test]
fn the_fee_ceiling_is_checked_on_the_built_transaction() {
    let h = Harness::new();
    let (sp, _, _) = split(43);
    let built = h.backend.build_lock("ZPH", &sp, COIN).unwrap().unwrap();
    let mut tx = h
        .backend
        .with_wallet(false, |w| {
            w.transfer(
                Asset::Zph,
                Asset::Zph,
                vec![Destination { address: standard_address(&split(44).0.address)?, amount: COIN }],
                0,
                Vec::new(),
                FEE_PRIORITY,
                0,
                false,
                true,
            )
            .map_err(svc)
        })
        .unwrap()
        .remove(0);
    assert!(built.fee > 0 && built.fee <= fee_ceiling(tx.weight));
    check_fee(&tx).unwrap();
    // The builder's record disagrees with what the chain would burn.
    tx.fee += 1;
    assert_eq!(check_fee(&tx).unwrap_err().0, "fee_mismatch");
    // A RingCT fee above the ceiling of the transaction's own weight.
    let huge = fee_ceiling(4 * tx.weight);
    let old = tx.tx.rct_base[1..].iter().position(|b| b & 0x80 == 0).unwrap() + 1;
    let mut base = vec![tx.tx.rct_base[0]];
    base.extend(varint(huge));
    base.extend_from_slice(&tx.tx.rct_base[1 + old..]);
    tx.tx.rct_base = base;
    tx.fee = huge;
    assert!(check_fee(&tx).unwrap_err().0.starts_with("fee_above_policy_ceiling:"));
    assert_eq!(fee_ceiling(1000), 1000 * POLICY_MAX_FEE_PER_BYTE);
    assert_eq!(fee_ceiling(1).checked_rem(MAX_FEE_QUANTIZATION_MASK), Some(0));
}

/// M3-07: a forged encrypted amount against a commitment to the real
/// amount is never credited: the lock check never reports it confirmed,
/// and walletd's own commitment check refuses it.
#[test]
fn a_forged_encrypted_amount_is_never_confirmed() {
    let h = Harness::new();
    let (sp, _, v) = split(51);
    let real = COIN;
    let forged = 100 * COIN;
    let built = h.backend.build_lock("ZPH", &sp, real).unwrap().unwrap();
    let honest = Transaction::from_bytes(&built.tx_metadata).unwrap();
    let scanner = WalletScanner::new(ZEPHYR_NETWORK, PublicKey(sp.spend), SecretKey(v.to_bytes()), &[]);
    let owned = scanner.scan_transaction(&ScannableTransaction::from_transaction(&honest).unwrap(), 0).unwrap();
    let out = owned[0].clone();
    assert!(wire_amount_check(&out, &built.tx_metadata), "the honest output passes");

    // The same transaction with the split output's ecdhInfo re-encrypted to
    // `forged`; its outPk still commits to `real`.
    let mut tx = honest.clone();
    let r = ecdh_amount_range(&tx, out.output_index as usize);
    let delta: Vec<u8> = real.to_le_bytes().iter().zip(forged.to_le_bytes()).map(|(a, b)| a ^ b).collect();
    for (byte, d) in tx.rct_base[r].iter_mut().zip(delta) {
        *byte ^= d;
    }
    // The scanner drops it: the opening does not match the commitment.
    assert!(scanner.scan_transaction(&ScannableTransaction::from_transaction(&tx).unwrap(), 0).unwrap().is_empty());
    // walletd's check refuses it too, for an output claiming the forged
    // amount (and for the honest output against the forged bytes).
    let mut claim = out.clone();
    claim.tx_hash = zephyr_crypto::Hash(tx.hash());
    claim.amount = forged;
    assert!(!wire_amount_check(&claim, &tx.to_bytes()));
    claim.amount = real;
    assert!(!wire_amount_check(&claim, &tx.to_bytes()));
    // The honest output against another transaction's bytes is refused.
    assert!(!wire_amount_check(&out, &tx.to_bytes()));

    // Mined and buried, the forged lock is never confirmed for `forged`.
    let lock_height = h.chain.lock().unwrap().ids.len() as u64;
    h.chain.lock().unwrap().pool.push(tx);
    h.mine(10);
    let verdict = h.backend.check_lock(&lock_req(&sp, v, "ZPH", forged, lock_height)).unwrap();
    assert!(!matches!(verdict, LockVerdict::Confirmed { .. }), "{verdict:?}");
}

/// M3-07: the amount is re-checked against the bytes both nodes serve:
/// served bytes with the same prefix (keys, asset, extra) as the scanned
/// transaction but a forged `ecdhInfo` are never confirmed.
#[test]
fn a_lock_whose_served_bytes_differ_from_the_scanned_ones_is_rejected() {
    let (a, b) = twin_chains();
    let h = Harness::over(a.clone(), b.clone());
    let (sp, _, v) = split(52);
    let amount = 2 * COIN;
    let built = h.backend.build_lock("ZPH", &sp, amount).unwrap().unwrap();
    let tx = Transaction::from_bytes(&built.tx_metadata).unwrap();
    for c in [&a, &b] {
        c.lock().unwrap().pool.push(tx.clone());
        c.lock().unwrap().mine(10);
    }
    let height = a.lock().unwrap().ids.len() as u64 - 11;
    let req = lock_req(&sp, v, "ZPH", amount, height);
    assert!(matches!(h.backend.check_lock(&req).unwrap(), LockVerdict::Confirmed { .. }));
    // Both nodes now serve, under this txid, the same transaction with every
    // output's encrypted amount altered: the prefix facts (one key match,
    // the asset, unlock time, extra) are unchanged.
    let mut forged = tx.clone();
    for i in 0..forged.prefix.vout.len() {
        let r = ecdh_amount_range(&forged, i);
        forged.rct_base[r.start] ^= 0x01;
    }
    for c in [&a, &b] {
        c.lock().unwrap().facts_override.insert(built.tx_hash.clone(), forged.to_bytes());
    }
    let verdict = h.backend.check_lock(&req).unwrap();
    match &verdict {
        LockVerdict::Rejected { reasons, .. } => {
            assert!(reasons.iter().any(|r| r.contains("wire RingCT amount")), "{reasons:?}");
        }
        other => panic!("{other:?}"),
    }
}

/// The lock of `split(seed)`, relayed and buried, and its sweep request.
fn swept_lock(h: &Harness, seed: u8, amount: u64) -> SweepRequest {
    let (sp, s, v) = split(seed);
    let built = h.backend.build_lock("ZYS", &sp, amount).unwrap().unwrap();
    h.backend.relay_lock("ZYS", &built).unwrap();
    let lock_height = h.chain.lock().unwrap().ids.len() as u64;
    h.mine(10);
    SweepRequest {
        split: sp,
        spend_key: s,
        view_key: v,
        asset_type: "ZYS".into(),
        restore_height: lock_height,
        destination: h.backend.receive_address().unwrap(),
    }
}

/// M3-14: a sweep is recorded before it is relayed and reported again
/// only while a node still has it; dropped by both, it is swept anew.
#[test]
fn a_dropped_sweep_is_swept_again() {
    let h = Harness::new();
    let req = swept_lock(&h, 61, 5 * COIN);
    let first = h.backend.sweep_output(&req).unwrap();
    assert_eq!(first.remaining_balance, Some(0));
    let record = h.backend.split_path("sweep-relay", &req.split.address);
    let rec: SweepRecord = serde_json::from_slice(&std::fs::read(&record).unwrap()).unwrap();
    assert_eq!(rec.receipt(), first);
    assert!(h.backend.split_path("sweep", &req.split.address).exists(), "the split wallet is stored");
    // Still in the pool: the same sweep, nothing new relayed.
    assert_eq!(h.backend.sweep_output(&req).unwrap(), first);
    assert_eq!(h.chain.lock().unwrap().pool.len(), 1);

    // Both nodes drop it (one shared chain here): swept anew.
    h.chain.lock().unwrap().pool.clear();
    let second = h.backend.sweep_output(&req).unwrap();
    assert_ne!(second.tx_hashes, first.tx_hashes);
    assert_eq!(second.amount + second.fee, 5 * COIN);
    let pool: Vec<String> = h.chain.lock().unwrap().pool.iter().map(|t| to_hex(&t.hash())).collect();
    assert_eq!(pool, second.tx_hashes);
    // Mined: still the answer, and confirmed.
    h.mine(10);
    assert_eq!(h.backend.sweep_output(&req).unwrap().tx_hashes, second.tx_hashes);
    assert_eq!(h.backend.sweep_confirmed(&second.tx_hashes, 10).unwrap(), Some(second.tx_hashes[0].clone()));
}

/// M3-14: a sweep zephyr-rs relayed itself (a `Pending` entry of the split
/// wallet, as M3 built them) is reported only while a node still has it.
#[test]
fn a_dropped_pending_sweep_in_the_wallet_history_is_swept_again() {
    let h = Harness::new();
    let req = swept_lock(&h, 62, 3 * COIN);
    let keys =
        keys_from_secrets(ZEPHYR_NETWORK, SecretKey(req.spend_key.to_bytes()), SecretKey(req.view_key.to_bytes()));
    let wallet = h.backend.split_path("sweep", &req.split.address);
    let legacy = {
        let mut w = h.backend.sweep_wallet(&keys, &wallet, req.restore_height).unwrap();
        let dest = standard_address(&req.destination).unwrap();
        let built = w.sweep_all(Asset::Zys, dest, 0, Vec::new(), FEE_PRIORITY, 1, 0, 0, false).unwrap();
        w.store().unwrap();
        to_hex(&built[0].tx_hash.0)
    };
    // In the pool: reported, nothing new relayed.
    assert_eq!(h.backend.sweep_output(&req).unwrap().tx_hashes, std::slice::from_ref(&legacy));
    assert_eq!(h.chain.lock().unwrap().pool.len(), 1);
    // Dropped: the wallet is rebuilt from the chain and the output swept anew.
    h.chain.lock().unwrap().pool.clear();
    let again = h.backend.sweep_output(&req).unwrap();
    assert_ne!(again.tx_hashes, [legacy]);
    assert_eq!(again.amount + again.fee, 3 * COIN);
    assert_eq!(h.chain.lock().unwrap().pool.len(), 1);
}
