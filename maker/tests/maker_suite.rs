// SPDX-License-Identifier: AGPL-3.0-or-later
//! Comprehensive automated test matrix `MK-01`..`MK-14`, `OR-01`, and full
//! `SOL <-> ZPH` public & shielded E2E across `0`, `5`, and `50` bps adapters
//! with bilateral `ADR-005` memo ON / OFF / mixed.

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use parnote_ffi_common::{
    callbacks::{
        HostClockCallback, HostHttpTransportCallback, HostWalletCallback,
        HostWalletTwoPhaseCallback,
    },
    client::CommonClient,
    error::{CommonError, CommonResult},
    types::{
        CommonBuiltLock, CommonClientConfig, CommonCosignRequest, CommonCreateSwapParams,
        CommonDevnetPinsConfig, CommonEndpointConfig, CommonHttpHeader, CommonHttpResponse,
        CommonLockCheckRequest, CommonLockReceipt, CommonLockVerdict, CommonOpeningKind,
        CommonOwnOutgoing, CommonRole, CommonSplitAddress, CommonSwapAction, CommonSweepReceipt,
        CommonSweepRequest, CommonT0Profile,
    },
};
use parnote_maker::{
    config::MakerConfig,
    engine::{MakerDaemon, SwapConfirmRequest, SwapPoksWire},
    error::{MakerError, OperatorAlert},
    http_api::{ApiClockAndTip, MakerHttpServer},
    jcs::to_jcs_string,
    lease::SingleWriterLease,
    pow::solve_pow,
    pricing::{INDICATIVE_QUOTE_DOMAIN, SwapDirection},
    retention::RetentionSchedule,
    risk::{InventorySnapshot, RiskController, urgent_fee_cap},
    sponsor::{
        AtomicBundleSubmitter, AtomicSubmissionMode, SponsorChainContext, SponsorController,
        SponsorRequest, SponsorSubmission, UnavailableSponsorSubmitter,
    },
    wallet_pool::{WalletRpcPool, WalletWorker},
};
use parnote_sdk_core::{
    consts::{FLAG_BIND_FEE_RECIPIENT, FLAG_HAS_ADAPTER_DATA_HASH, LAMPORTS_PER_SOL},
    escrow::{
        Status, SwapTerms,
        ix::{self as eix, EscrowDeployment, EscrowIxKind},
    },
    keys::{WalletRoot, address},
    mirror::registry::MakerAnnouncement,
    pool::TransactArgs,
    solana::{
        compute_budget::with_budget_explicit_price,
        message::{Message, decode_transaction},
        pubkey::{Pubkey, well_known},
    },
    swap::oracle_memo::OracleMemo,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const START_TS: i64 = 1_900_000_000;

// ---------------------------------------------------------------------------
// Deterministic in-memory Solana RPC + Clock + Target Wallet simulation
// ---------------------------------------------------------------------------

struct SimClock {
    utc: AtomicI64,
    mono_ms: AtomicU64,
    tip: AtomicU64,
}

impl SimClock {
    fn new(utc: i64, tip: u64) -> Self {
        SimClock {
            utc: AtomicI64::new(utc),
            mono_ms: AtomicU64::new(10_000),
            tip: AtomicU64::new(tip),
        }
    }
    fn advance(&self, secs: i64) {
        self.utc.fetch_add(secs, Ordering::SeqCst);
        self.mono_ms
            .fetch_add((secs.max(0) as u64) * 1_000, Ordering::SeqCst);
    }
    fn advance_utc_only(&self, secs: i64) {
        self.utc.fetch_add(secs, Ordering::SeqCst);
    }
    fn set_tip(&self, tip: u64) {
        self.tip.store(tip, Ordering::SeqCst);
    }
}

impl HostClockCallback for SimClock {
    fn monotonic_ms(&self) -> CommonResult<u64> {
        Ok(self.mono_ms.load(Ordering::SeqCst))
    }
    fn device_utc(&self) -> CommonResult<i64> {
        Ok(self.utc.load(Ordering::SeqCst))
    }
}

impl ApiClockAndTip for SimClock {
    fn now_utc(&self) -> i64 {
        self.utc.load(Ordering::SeqCst)
    }
    fn target_tip(&self) -> u64 {
        self.tip.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct SimChainState {
    slot: u64,
    block_height: u64,
    accounts: BTreeMap<Pubkey, (Pubkey, Vec<u8>)>,
    balances: BTreeMap<Pubkey, u64>,
    landed_sigs: Vec<String>,
    recorded_txs: Vec<Vec<u8>>,
    escrow_program: Pubkey,
    deployer_fee_bps: u16,
}

struct SimRpc {
    clock: Arc<SimClock>,
    state: Mutex<SimChainState>,
}

fn b64_enc(data: &[u8]) -> String {
    parnote_sdk_core::rpc::quorum::base64_encode(data)
}

fn b64_dec(s: &str) -> Vec<u8> {
    parnote_sdk_core::rpc::quorum::base64_decode(s).unwrap()
}

fn make_program_accounts(prog_id: Pubkey, elf: &[u8]) -> (Pubkey, Vec<u8>, Pubkey, Vec<u8>) {
    let (pdata_key, _) =
        Pubkey::find_program_address(&[prog_id.as_bytes()], &well_known::bpf_loader_upgradeable());
    let mut prog_data = Vec::with_capacity(36);
    prog_data.extend_from_slice(&2u32.to_le_bytes());
    prog_data.extend_from_slice(pdata_key.as_bytes());
    let mut pdata_bytes = Vec::with_capacity(45 + elf.len());
    pdata_bytes.extend_from_slice(&3u32.to_le_bytes());
    pdata_bytes.extend_from_slice(&100u64.to_le_bytes()); // deploy slot
    pdata_bytes.push(0u8); // None (--final)
    pdata_bytes.extend_from_slice(&[0u8; 32]);
    pdata_bytes.extend_from_slice(elf);
    (prog_id, prog_data, pdata_key, pdata_bytes)
}

#[allow(clippy::too_many_arguments)]
fn encode_escrow_full_raw(
    terms: &SwapTerms,
    program_id: &Pubkey,
    deployer_fee: u64,
    status: Status,
    flags: u8,
    open_ts: i64,
    t_claim_deadline: i64,
    revealed: [u8; 32],
) -> Vec<u8> {
    let addrs = terms.addresses(program_id);
    let mut b = vec![0u8; 400];
    b[0] = 1; // kind = Full
    b[1] = 3; // version = 3
    b[2] = status as u8;
    b[3] = flags;
    b[4] = addrs.state_bump;
    b[5] = addrs.vault_bump;
    b[8..40].copy_from_slice(&addrs.terms_hash);
    b[40..72].copy_from_slice(terms.alice_refund_auth.as_bytes());
    b[72..104].copy_from_slice(terms.bob_claim_auth.as_bytes());
    b[104..136].copy_from_slice(&terms.S_a);
    b[136..168].copy_from_slice(&terms.S_b);
    b[168..200].copy_from_slice(&terms.U_a);
    b[200..232].copy_from_slice(&terms.U_b);
    b[232..248].copy_from_slice(&terms.alice_salt);
    b[248..264].copy_from_slice(&terms.bob_salt);
    b[264..272].copy_from_slice(&terms.zeph_height_hint.to_le_bytes());
    b[272..280].copy_from_slice(&terms.payout_amount.to_le_bytes());
    b[280..288].copy_from_slice(&deployer_fee.to_le_bytes());
    b[288..296].copy_from_slice(&terms.claim_stipend.to_le_bytes());
    b[296..304].copy_from_slice(&open_ts.to_le_bytes());
    b[304..312].copy_from_slice(&terms.t0.to_le_bytes());
    b[312..320].copy_from_slice(&terms.t_ready_deadline.to_le_bytes());
    b[320..328].copy_from_slice(&terms.t2.to_le_bytes());
    b[328..332].copy_from_slice(&terms.claim_window.to_le_bytes());
    b[336..344].copy_from_slice(&t_claim_deadline.to_le_bytes());
    b[344..376].copy_from_slice(&revealed);
    b[384..400].copy_from_slice(&terms.asset_chain_tag.0);
    b
}

fn shrink_full_to_settled(full: &[u8], settled_at: i64) -> Vec<u8> {
    let mut s = vec![0u8; 216];
    let status = full[2];
    s[0] = 2; // kind = Settled
    s[1] = 3; // version = 3
    s[2] = status;
    s[3] = full[3] | 0x02; // preserve stipend_disbursed + set FLAG_VAULT_SETTLED
    s[4] = full[4];
    s[5] = full[5];
    s[8..16].copy_from_slice(&settled_at.to_le_bytes());
    s[16..24].copy_from_slice(&full[264..272]); // zeph_height_hint
    s[24..56].copy_from_slice(&full[40..72]); // alice_refund_auth
    s[56..88].copy_from_slice(&full[72..104]); // bob_claim_auth
    if status == Status::Claimed as u8 {
        // Alice recovers ZPH using alice_salt, U_b, revealed_scalar, S_b
        s[88..104].copy_from_slice(&full[232..248]); // alice_salt
        s[104..136].copy_from_slice(&full[200..232]); // U_b
        s[136..168].copy_from_slice(&full[344..376]); // revealed_scalar
        s[184..216].copy_from_slice(&full[136..168]); // S_b
    } else if status == Status::Refunded as u8 {
        // Bob recovers ZPH using bob_salt, U_a, revealed_scalar, S_a
        s[88..104].copy_from_slice(&full[248..264]); // bob_salt
        s[104..136].copy_from_slice(&full[168..200]); // U_a
        s[136..168].copy_from_slice(&full[344..376]); // revealed_scalar
        s[184..216].copy_from_slice(&full[104..136]); // S_a
    }
    s[168..184].copy_from_slice(&full[384..400]); // asset_chain_tag
    s
}

impl SimRpc {
    fn new(
        clock: Arc<SimClock>,
        pool_id: Pubkey,
        pool_elf: &[u8],
        esc_id: Pubkey,
        esc_elf: &[u8],
        deployer_fee_bps: u16,
    ) -> Self {
        let mut st = SimChainState {
            slot: 1_000,
            block_height: 500,
            escrow_program: esc_id,
            deployer_fee_bps,
            ..Default::default()
        };
        let ldr = well_known::bpf_loader_upgradeable();
        let (p1, d1, pd1, pdd1) = make_program_accounts(pool_id, pool_elf);
        let (p2, d2, pd2, pdd2) = make_program_accounts(esc_id, esc_elf);
        st.accounts.insert(p1, (ldr, d1));
        st.accounts.insert(pd1, (ldr, pdd1));
        st.accounts.insert(p2, (ldr, d2));
        st.accounts.insert(pd2, (ldr, pdd2));
        SimRpc {
            clock,
            state: Mutex::new(st),
        }
    }

    fn fund(&self, pk: Pubkey, lamports: u64) {
        self.state.lock().unwrap().balances.insert(pk, lamports);
    }

    fn apply_tx(&self, wire: &[u8]) {
        let Ok(dec) = decode_transaction(wire) else {
            return;
        };
        let sig_b58 = bs58::encode(dec.signatures[0]).into_string();
        let now = self.clock.now_utc();
        let mut st = self.state.lock().unwrap();
        st.slot += 1;
        st.block_height += 1;
        st.landed_sigs.push(sig_b58);
        st.recorded_txs.push(wire.to_vec());

        let esc_prog = st.escrow_program;
        let bps = st.deployer_fee_bps;
        for ix in &dec.instructions {
            let pid = dec.static_keys[ix.program_id_index as usize];
            if pid != esc_prog || ix.data.is_empty() {
                continue;
            }
            match EscrowIxKind::from_disc(ix.data[0]) {
                Some(EscrowIxKind::OpenSwapPublic) if ix.data.len() >= 305 => {
                    if let Ok(terms) = SwapTerms::from_bytes(&ix.data[1..305]) {
                        let addrs = terms.addresses(&esc_prog);
                        let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, bps)
                            .unwrap_or(0);
                        let raw = encode_escrow_full_raw(
                            &terms,
                            &esc_prog,
                            df,
                            Status::Open,
                            0,
                            now,
                            0,
                            [0u8; 32],
                        );
                        st.accounts.insert(addrs.state, (esc_prog, raw));
                    }
                }
                Some(EscrowIxKind::CreateSwap) if ix.data.len() >= 305 => {
                    if let Ok(terms) = SwapTerms::from_bytes(&ix.data[1..305]) {
                        let addrs = terms.addresses(&esc_prog);
                        let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, bps)
                            .unwrap_or(0);
                        let raw = encode_escrow_full_raw(
                            &terms,
                            &esc_prog,
                            df,
                            Status::Unfunded,
                            0,
                            now,
                            0,
                            [0u8; 32],
                        );
                        st.accounts.insert(addrs.state, (esc_prog, raw));
                    }
                }
                Some(EscrowIxKind::FundSwapFromPool) => {
                    for &acc_idx in &ix.accounts {
                        let pk = dec.static_keys[acc_idx as usize];
                        if let Some((owner, bytes)) = st.accounts.get_mut(&pk)
                            && *owner == esc_prog
                            && bytes.len() == 400
                            && bytes[2] == Status::Unfunded as u8
                        {
                            bytes[2] = Status::Open as u8;
                            break;
                        }
                    }
                }
                Some(EscrowIxKind::SetReady) => {
                    let state_pk = dec.static_keys[ix.accounts[0] as usize];
                    if let Some((_, bytes)) = st.accounts.get_mut(&state_pk)
                        && bytes.len() == 400
                    {
                        bytes[2] = Status::Ready as u8;
                        bytes[3] |= 0x01; // stipend disbursed
                        let cw = u32::from_le_bytes(bytes[328..332].try_into().unwrap()) as i64;
                        let tcd = now + cw;
                        bytes[336..344].copy_from_slice(&tcd.to_le_bytes());
                    }
                }
                Some(EscrowIxKind::Claim) if ix.data.len() == 33 => {
                    let state_pk = dec.static_keys[ix.accounts[0] as usize];
                    if let Some((_, bytes)) = st.accounts.get_mut(&state_pk)
                        && bytes.len() == 400
                    {
                        bytes[2] = Status::Claimed as u8;
                        bytes[344..376].copy_from_slice(&ix.data[1..33]);
                    }
                }
                Some(EscrowIxKind::Refund) if ix.data.len() == 33 => {
                    let state_pk = dec.static_keys[ix.accounts[0] as usize];
                    if let Some((_, bytes)) = st.accounts.get_mut(&state_pk)
                        && bytes.len() == 400
                    {
                        bytes[2] = Status::Refunded as u8;
                        bytes[344..376].copy_from_slice(&ix.data[1..33]);
                    }
                }
                Some(EscrowIxKind::SettlePublic) | Some(EscrowIxKind::SettleToPool) => {
                    let state_pk = dec.static_keys[ix.accounts[0] as usize];
                    if let Some((_, bytes)) = st.accounts.get_mut(&state_pk)
                        && bytes.len() == 400
                    {
                        *bytes = shrink_full_to_settled(bytes, now);
                    }
                }
                _ => {}
            }
        }
    }
}

impl HostHttpTransportCallback for SimRpc {
    fn post(
        &self,
        _url: String,
        _headers: Vec<CommonHttpHeader>,
        body: Vec<u8>,
    ) -> CommonResult<CommonHttpResponse> {
        let req: Value = serde_json::from_slice(&body).map_err(|e| CommonError::Encoding {
            message: e.to_string(),
        })?;
        let id = req.get("id").cloned().unwrap_or(json!(1));
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req
            .get("params")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        let now = self.clock.now_utc();
        let result = match method {
            "getEpochInfo" => {
                let st = self.state.lock().unwrap();
                json!({ "absoluteSlot": st.slot, "blockHeight": st.block_height, "epoch": 1, "slotIndex": 1, "slotsInEpoch": 432000 })
            }
            "getLatestBlockhash" => {
                let st = self.state.lock().unwrap();
                let mut bh = [0u8; 32];
                bh[0..8].copy_from_slice(&st.block_height.to_le_bytes());
                json!({
                    "context": { "slot": st.slot },
                    "value": { "blockhash": bs58::encode(bh).into_string(), "lastValidBlockHeight": st.block_height + 150 }
                })
            }
            "getMinimumBalanceForRentExemption" => json!(890_880u64),
            "getBalance" => {
                let st = self.state.lock().unwrap();
                let pk = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| Pubkey::from_base58(s).ok());
                let bal = pk
                    .and_then(|k| st.balances.get(&k).copied())
                    .unwrap_or(10 * LAMPORTS_PER_SOL);
                json!({ "context": { "slot": st.slot }, "value": bal })
            }
            "getMultipleAccounts" => {
                let st = self.state.lock().unwrap();
                let keys = params
                    .first()
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut values = Vec::with_capacity(keys.len());
                for k in keys {
                    let s = k.as_str().unwrap_or("");
                    let pk = Pubkey::from_base58(s).unwrap_or(Pubkey([0u8; 32]));
                    if pk == well_known::sysvar_clock() {
                        let mut clk = vec![0u8; 40];
                        clk[0..8].copy_from_slice(&st.slot.to_le_bytes());
                        clk[32..40].copy_from_slice(&now.to_le_bytes());
                        values.push(json!({
                            "data": [b64_enc(&clk), "base64"],
                            "owner": "Sysvar1111111111111111111111111111111111111",
                            "lamports": 1,
                            "executable": false
                        }));
                    } else if let Some((owner, data)) = st.accounts.get(&pk) {
                        values.push(json!({
                            "data": [b64_enc(data), "base64"],
                            "owner": owner.to_base58(),
                            "lamports": st.balances.get(&pk).copied().unwrap_or(10_000_000),
                            "executable": false
                        }));
                    } else if let Some(bal) = st.balances.get(&pk) {
                        values.push(json!({
                            "data": ["", "base64"],
                            "owner": well_known::SYSTEM_PROGRAM.to_base58(),
                            "lamports": bal,
                            "executable": false
                        }));
                    } else {
                        values.push(Value::Null);
                    }
                }
                json!({ "context": { "slot": st.slot }, "value": values })
            }
            "getAccountInfo" => {
                let st = self.state.lock().unwrap();
                let pk = params
                    .first()
                    .and_then(Value::as_str)
                    .and_then(|s| Pubkey::from_base58(s).ok());
                let val = pk
                    .and_then(|k| st.accounts.get(&k))
                    .map(|(o, d)| json!({ "data": [b64_enc(d), "base64"], "owner": o.to_base58(), "lamports": 10_000_000, "executable": false }))
                    .unwrap_or(Value::Null);
                json!({ "context": { "slot": st.slot }, "value": val })
            }
            "getRecentPrioritizationFees" => json!([{ "slot": 1000, "prioritizationFee": 1000 }]),
            "simulateTransaction" => {
                json!({ "context": { "slot": 1000 }, "value": { "err": null, "unitsConsumed": 10_000 } })
            }
            "sendTransaction" => {
                let raw_b64 = params.first().and_then(Value::as_str).unwrap_or("");
                let wire = b64_dec(raw_b64);
                let dec = decode_transaction(&wire).unwrap();
                let sig_b58 = bs58::encode(dec.signatures[0]).into_string();
                self.apply_tx(&wire);
                json!(sig_b58)
            }
            "getSignatureStatuses" => {
                let st = self.state.lock().unwrap();
                let sigs = params
                    .first()
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let vals: Vec<Value> = sigs
                    .iter()
                    .map(|s| {
                        let ss = s.as_str().unwrap_or("");
                        if st.landed_sigs.iter().any(|l| l == ss) {
                            json!({ "slot": st.slot, "confirmations": null, "err": null, "confirmationStatus": "finalized" })
                        } else {
                            Value::Null
                        }
                    })
                    .collect();
                json!({ "context": { "slot": st.slot }, "value": vals })
            }
            "getProgramAccounts" => {
                let st = self.state.lock().unwrap();
                let vals: Vec<Value> = st
                    .accounts
                    .iter()
                    .filter(|(_, (o, _))| *o == st.escrow_program)
                    .map(|(pk, (o, d))| {
                        json!({
                            "pubkey": pk.to_base58(),
                            "account": { "data": [b64_enc(d), "base64"], "owner": o.to_base58(), "lamports": 10_000_000, "executable": false }
                        })
                    })
                    .collect();
                json!(vals)
            }
            "getSignaturesForAddress" => json!([]),
            _ => Value::Null,
        };
        let resp =
            serde_json::to_vec(&json!({ "jsonrpc": "2.0", "id": id, "result": result })).unwrap();
        Ok(CommonHttpResponse {
            status: 200,
            retry_after_s: None,
            body: resp,
        })
    }

    fn get(
        &self,
        _url: String,
        _headers: Vec<CommonHttpHeader>,
    ) -> CommonResult<CommonHttpResponse> {
        Ok(CommonHttpResponse {
            status: 200,
            retry_after_s: None,
            body: Vec::new(),
        })
    }
}

struct SimTargetWallet {
    clock: Arc<SimClock>,
    locked: Mutex<BTreeMap<String, (String, u64, u64)>>, // split_addr -> (tx_hash, amount, confs)
    swept: Mutex<Vec<String>>,
    lock_calls: AtomicUsize,
}

impl SimTargetWallet {
    fn new(clock: Arc<SimClock>) -> Self {
        SimTargetWallet {
            clock,
            locked: Mutex::new(BTreeMap::new()),
            swept: Mutex::new(Vec::new()),
            lock_calls: AtomicUsize::new(0),
        }
    }

    fn set_confs(&self, split_addr: &str, confs: u64) {
        if let Some(e) = self.locked.lock().unwrap().get_mut(split_addr) {
            e.2 = confs;
        }
    }
}

impl HostWalletCallback for SimTargetWallet {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        Ok(self.clock.target_tip())
    }
    fn is_chain_paused(&self) -> CommonResult<bool> {
        Ok(false)
    }
    fn get_receive_address(&self) -> CommonResult<String> {
        Ok("ZEPHYR_DEST".into())
    }
    fn estimate_fee(&self, _: u64) -> CommonResult<u64> {
        Ok(500_000_000)
    }
    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        let n = self.lock_calls.fetch_add(1, Ordering::SeqCst);
        let h = format!("{:064x}", 0x1000 + n);
        self.locked
            .lock()
            .unwrap()
            .insert(split.address, (h.clone(), amount, 0));
        Ok(CommonLockReceipt {
            tx_hash: h,
            fee: 500_000_000,
        })
    }
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        if let Some((h, amt, confs)) = self.locked.lock().unwrap().get(&req.split.address).cloned()
        {
            if confs >= req.target_min_conf as u64 {
                Ok(CommonLockVerdict::Confirmed {
                    tx_hash: h,
                    output_key: "cc".repeat(32),
                    amount: amt,
                })
            } else {
                Ok(CommonLockVerdict::Pending {
                    tx_hash: h,
                    confirmations: confs,
                })
            }
        } else {
            Ok(CommonLockVerdict::NotFound)
        }
    }
    fn sweep_split_output(&self, _req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        let h = "ee".repeat(32);
        self.swept.lock().unwrap().push(h.clone());
        Ok(CommonSweepReceipt {
            tx_hashes: vec![h],
            amount: 1_000_000_000_000,
            fee: 500_000_000,
            remaining_balance: Some(0),
        })
    }
}

impl HostWalletTwoPhaseCallback for SimTargetWallet {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        let n = self.lock_calls.fetch_add(1, Ordering::SeqCst);
        let h = format!("{:064x}", 0x2000 + n);
        let meta = format!("meta:{}:{amount}", split.address).into_bytes();
        Ok(Some(CommonBuiltLock {
            tx_hash: h,
            tx_metadata: meta,
            fee: 500_000_000,
        }))
    }
    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        let s = String::from_utf8(built.tx_metadata.clone()).unwrap();
        let parts: Vec<&str> = s.split(':').collect();
        let addr = parts[1].to_string();
        let amt: u64 = parts[2].parse().unwrap();
        self.locked
            .lock()
            .unwrap()
            .entry(addr)
            .or_insert((built.tx_hash.clone(), amt, 0));
        Ok(CommonLockReceipt {
            tx_hash: built.tx_hash.clone(),
            fee: built.fee,
        })
    }
    fn own_outgoing_to_split(&self, split: CommonSplitAddress) -> CommonResult<CommonOwnOutgoing> {
        match self.locked.lock().unwrap().get(&split.address) {
            Some((h, _, _)) => Ok(CommonOwnOutgoing::Found { tx_hash: h.clone() }),
            None => Ok(CommonOwnOutgoing::NotFound),
        }
    }
    fn sweep_confirmed(&self, tx_hashes: Vec<String>, _: u32) -> CommonResult<Option<String>> {
        Ok(tx_hashes.first().cloned())
    }
    fn incoming_amounts_for_split(
        &self,
        _: CommonSplitAddress,
        _: String,
        _: u64,
    ) -> CommonResult<Vec<u64>> {
        Ok(Vec::new())
    }
}

struct TestEnv {
    _tmp: tempfile::TempDir,
    clock: Arc<SimClock>,
    rpc: Arc<SimRpc>,
    _pins: CommonDevnetPinsConfig,
    esc_id: Pubkey,
    maker_root: WalletRoot,
    taker_root: WalletRoot,
    maker_client: Arc<CommonClient>,
    taker_client: Arc<CommonClient>,
    daemon: Arc<MakerDaemon>,
    wallet: Arc<SimTargetWallet>,
}

fn setup_env(deployer_fee_bps: u16, maker_memo_opt_in: bool) -> TestEnv {
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(SimClock::new(START_TS, 1_000));
    let pool_id = Pubkey([0x11; 32]);
    let esc_id = Pubkey([0x22; 32]);
    let pool_elf = b"parnote-pool-test-elf-v3";
    let esc_elf = b"parnote-escrow-test-elf-v3";
    let fee_rec = if deployer_fee_bps == 0 {
        well_known::SYSTEM_PROGRAM
    } else {
        Pubkey([0x33; 32])
    };

    let rpc = Arc::new(SimRpc::new(
        Arc::clone(&clock),
        pool_id,
        pool_elf,
        esc_id,
        esc_elf,
        deployer_fee_bps,
    ));
    let pins = CommonDevnetPinsConfig {
        pool_program_id: pool_id.to_base58(),
        pool_elf_len: pool_elf.len() as u32,
        pool_elf_sha256_hex: hex::encode(Sha256::digest(pool_elf)),
        escrow_program_id: esc_id.to_base58(),
        escrow_elf_len: esc_elf.len() as u32,
        escrow_elf_sha256_hex: hex::encode(Sha256::digest(esc_elf)),
        deployer_fee_bps,
        deployer_fee_recipient: fee_rec.to_base58(),
    };

    let mk_cfg = |name: &str| CommonClientConfig {
        endpoints: vec![
            CommonEndpointConfig {
                url: "https://op1.example.com".into(),
                wss_url: None,
                operator_id: "op1".into(),
                caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
                rps_cap: 100,
                daily_budget: None,
                monthly_budget: None,
                bearer_token: None,
            },
            CommonEndpointConfig {
                url: "https://op2.example.org".into(),
                wss_url: None,
                operator_id: "op2".into(),
                caps: vec!["quorum".into(), "bulk".into(), "gpa".into()],
                rps_cap: 100,
                daily_budget: None,
                monthly_budget: None,
                bearer_token: None,
            },
        ],
        registry_url: None,
        registry_signer_pubkey: None,
        safety_allow_registry: false,
        allow_private_urls: true,
        http_timeout_ms: 5_000,
        rent_ttl_ms: 60_000,
        max_cache_entries: 128,
        burned_keys_path: Some(
            tmp.path()
                .join(format!("{name}-burned.json"))
                .to_string_lossy()
                .into_owned(),
        ),
        key_allocator_path: Some(
            tmp.path()
                .join(format!("{name}-keys.json"))
                .to_string_lossy()
                .into_owned(),
        ),
    };

    let maker_root = WalletRoot::from_bytes([0x51; 64]);
    let taker_root = WalletRoot::from_bytes([0x61; 64]);
    rpc.fund(
        address(&maker_root.solana_main_account()),
        50 * LAMPORTS_PER_SOL,
    );
    rpc.fund(
        address(&taker_root.solana_main_account()),
        50 * LAMPORTS_PER_SOL,
    );

    let maker_client = Arc::new(
        CommonClient::new_devnet(
            None,
            String::new(),
            Some(maker_root.as_bytes().to_vec()),
            mk_cfg("maker"),
            pins.clone(),
            Some(clock.clone()),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap(),
    );
    let taker_client = Arc::new(
        CommonClient::new_devnet(
            None,
            String::new(),
            Some(taker_root.as_bytes().to_vec()),
            mk_cfg("taker"),
            pins.clone(),
            Some(clock.clone()),
            Some(rpc.clone()),
            None,
            None,
        )
        .unwrap(),
    );

    let mut cfg = MakerConfig::dev_default(
        tmp.path().join("maker-data"),
        tmp.path().join("maker-head"),
        esc_id.to_base58(),
        deployer_fee_bps,
    );
    cfg.include_oracle_memo = maker_memo_opt_in;
    cfg.pow_bits = 4; // fast deterministic PoW in tests

    let daemon = Arc::new(
        MakerDaemon::new(
            cfg,
            &maker_root,
            Arc::clone(&maker_client),
            "MAKER_ZPH_ADDR".into(),
            maker_client.wallet_public_solana_address(),
            None,
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );
    daemon.update_reference_feed(5_000_000_000, START_TS); // 50 ZPH/SOL
    daemon.update_inventory(50 * LAMPORTS_PER_SOL, 10_000_000_000_000_000);
    let wallet = Arc::new(SimTargetWallet::new(Arc::clone(&clock)));

    TestEnv {
        _tmp: tmp,
        clock,
        rpc,
        _pins: pins,
        esc_id,
        maker_root,
        taker_root,
        maker_client,
        taker_client,
        daemon,
        wallet,
    }
}

fn build_solved_init_body(
    env: &TestEnv,
    direction: &str,
    payout: u64,
    opening: Option<&str>,
    taker_opt_in_memo: bool,
    taker_key_index: u32,
) -> (Value, String) {
    let now = env.clock.now_utc();
    let q = env
        .daemon
        .handle_quote(direction, "zephyr:ZPH", Some(payout), None, now)
        .unwrap();
    let taker_role = if direction == "sol_to_zph" {
        CommonRole::Alice
    } else {
        CommonRole::Bob
    };
    let offer = env.taker_client.new_swap_offer(taker_role).unwrap();
    let taker_auth = env
        .taker_client
        .wallet_swap_auth_address(taker_role, taker_key_index);

    let mut body = json!({
        "quote_id": q.quote_id,
        "direction": direction,
        "asset": "zephyr:ZPH",
        "payout_amount": q.payout_amount,
        "target_amount": q.target_amount,
        "opening": opening,
        "taker_auth_pubkey": taker_auth,
        "taker_offer": {
            "spend_pub_hex": offer.spend_pub_hex,
            "view_pub_hex": offer.view_pub_hex,
            "salt_hex": offer.salt_hex,
        },
        "zeph_height_hint": env.clock.target_tip(),
        "include_oracle_memo": taker_opt_in_memo,
        "pow": {
            "nonce_hex": q.pow_challenge.nonce_hex,
        }
    });
    let jcs = to_jcs_string(&body).unwrap();
    let req_hash: [u8; 32] = Sha256::digest(jcs.as_bytes()).into();
    let maker_key = env.maker_root.maker_key().verifying_key().to_bytes();
    let nonce: [u8; 16] = hex::decode(&q.pow_challenge.nonce_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let sol = solve_pow(&maker_key, &nonce, &req_hash, q.pow_challenge.pow_bits);
    body["pow"]["solution_hex"] = json!(hex::encode(sol));
    (body, q.pow_challenge.nonce_hex)
}

// ---------------------------------------------------------------------------
// MK-01..MK-14 + OR-01 + Full E2E Test Matrix
// ---------------------------------------------------------------------------

#[test]
fn mk_01_and_mk_02_wal_restart_and_wal_head_rollback_alert() {
    let env = setup_env(50, true);
    let (body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    let init = env
        .daemon
        .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap();

    // Taker proves keys & confirms
    let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
    let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
    let taker_poks = env
        .taker_client
        .prove_swap_keys(CommonRole::Alice, ffi_terms.clone())
        .unwrap();
    env.daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init.swap_id_hex.clone(),
                session_token: init.session_token.clone(),
                taker_poks: SwapPoksWire {
                    spend_pok_hex: taker_poks.spend_pok_hex,
                    view_pok_hex: taker_poks.view_pok_hex,
                },
            },
            env.clock.now_utc(),
        )
        .unwrap();

    let (wal_path, head_path) = env.daemon.swap_wal_paths(&init.swap_id_hex).unwrap();
    assert!(wal_path.exists() && head_path.exists());
    let wal_backup = std::fs::read(&wal_path).unwrap();

    // Advance on-chain state to Open and step maker (Bob) so WAL advances (IntentTargetLock + TargetLockBuilt + TargetLockSent)
    let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, 50).unwrap();
    env.rpc.state.lock().unwrap().accounts.insert(
        terms.addresses(&env.esc_id).state,
        (
            env.esc_id,
            encode_escrow_full_raw(
                &terms,
                &env.esc_id,
                df,
                Status::Open,
                0,
                START_TS,
                0,
                [0u8; 32],
            ),
        ),
    );
    let step = env
        .daemon
        .step_active_swap(
            &init.swap_id_hex,
            env.wallet.clone(),
            Some(env.wallet.clone()),
            env.clock.now_utc(),
        )
        .unwrap();
    assert_eq!(step.action, CommonSwapAction::Lock);
    assert!(step.lock_tx_hash.is_some());

    // MK-01: clean resume from WAL + head succeeds and preserves ADR-005 memo
    env.daemon
        .resume_swap_from_wal(
            init.swap_id_hex.clone(),
            SwapDirection::SolToZph,
            LAMPORTS_PER_SOL,
            "taker-1".into(),
            CommonT0Profile::MakerBobForSolTaker,
        )
        .unwrap();
    assert_eq!(
        env.daemon.active_swap_oracle_memo(&init.swap_id_hex),
        Some((true, init.oracle_memo.clone()))
    );

    // MK-02: overwrite `.wal` with older backup while `.head` has newer tip -> CRITICAL wal_rollback!
    std::fs::write(&wal_path, &wal_backup).unwrap();
    let err = env
        .daemon
        .resume_swap_from_wal(
            init.swap_id_hex.clone(),
            SwapDirection::SolToZph,
            LAMPORTS_PER_SOL,
            "taker-1".into(),
            CommonT0Profile::MakerBobForSolTaker,
        )
        .unwrap_err();
    assert!(
        matches!(err, MakerError::WalRollback { .. }),
        "expected WalRollback, got {err:?}"
    );
    assert!(
        env.daemon
            .alerts()
            .iter()
            .any(|a| matches!(a, OperatorAlert::WalRollback { .. })),
        "expected CRITICAL wal_rollback alert"
    );
}

#[test]
fn mk_03_split_brain_flock_boot_id_lease_refuses_second_instance() {
    let tmp = tempfile::tempdir().unwrap();
    let lease1 = SingleWriterLease::acquire(tmp.path()).unwrap();
    assert!(!lease1.boot_id.is_empty());

    let err = SingleWriterLease::acquire(tmp.path()).unwrap_err();
    assert!(
        matches!(err, MakerError::LeaseHeld(_)),
        "expected LeaseHeld, got {err:?}"
    );
    assert!(err.to_string().contains("lease_held"));

    drop(lease1);
    let lease2 = SingleWriterLease::acquire(tmp.path()).unwrap();
    assert_eq!(lease2.pid, std::process::id());
}

#[test]
fn mk_04_new_1_alice_ready_restart_manual_confirmation_alert() {
    let env = setup_env(50, true);
    let (body, _) = build_solved_init_body(
        &env,
        "zph_to_sol",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    let init = env
        .daemon
        .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap();
    let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
    let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
    let taker_poks = env
        .taker_client
        .prove_swap_keys(CommonRole::Bob, ffi_terms)
        .unwrap();
    env.daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init.swap_id_hex.clone(),
                session_token: init.session_token.clone(),
                taker_poks: SwapPoksWire {
                    spend_pok_hex: taker_poks.spend_pok_hex,
                    view_pok_hex: taker_poks.view_pok_hex,
                },
            },
            env.clock.now_utc(),
        )
        .unwrap();

    // Put state into Ready with now_hi close to t2 - 900 so fresh claim_window + 60s timer cannot finish!
    let t_near_t2 = terms.t2 - 1_500;
    env.clock.advance_utc_only(t_near_t2 - START_TS);
    let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, 50).unwrap();
    let tcd = t_near_t2 - 200;
    env.rpc.state.lock().unwrap().accounts.insert(
        terms.addresses(&env.esc_id).state,
        (
            env.esc_id,
            encode_escrow_full_raw(
                &terms,
                &env.esc_id,
                df,
                Status::Ready,
                1,
                START_TS,
                tcd,
                [0u8; 32],
            ),
        ),
    );

    let step = env
        .daemon
        .step_active_swap(
            &init.swap_id_hex,
            env.wallet.clone(),
            Some(env.wallet.clone()),
            env.clock.now_utc(),
        )
        .unwrap();
    assert!(
        matches!(step.action, CommonSwapAction::NeedsUser { .. }),
        "expected NeedsUser, got {:?}",
        step.action
    );
    assert!(
        env.daemon
            .alerts()
            .iter()
            .any(|a| matches!(a, OperatorAlert::ManualConfirmationRequired { .. })),
        "expected CRITICAL manual_confirmation_required alert"
    );
}

#[test]
fn mk_05_and_mk_06_fee_escalation_reserve_invariant_and_secret_budget_bypass() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = MakerConfig::dev_default(
        tmp.path().join("d"),
        tmp.path().join("h"),
        Pubkey([0x22; 32]).to_base58(),
        50,
    );

    // Monotonic fee escalation capped at min(2% payout, 0.05 SOL)
    let f0 = urgent_fee_cap(LAMPORTS_PER_SOL, Some(2_000), 0);
    let f1 = urgent_fee_cap(LAMPORTS_PER_SOL, Some(600), 1);
    let f2 = urgent_fee_cap(LAMPORTS_PER_SOL, Some(60), 3);
    assert!(f0 <= f1 && f1 <= f2);
    assert!(f2 <= LAMPORTS_PER_SOL * 2 / 100, "2% payout ceiling");
    let f_huge = urgent_fee_cap(100 * LAMPORTS_PER_SOL, Some(30), 5);
    assert!(f_huge <= LAMPORTS_PER_SOL / 20, "0.05 SOL hard ceiling");

    // SOL fee-reserve invariant blocks new swap when balance insufficient
    let mut risk = RiskController::new(Arc::new(AtomicBool::new(false)));
    let low_inv = InventorySnapshot {
        sol_available_lamports: 400_000_000, // below hot floor + reserve
        zph_available_atomic: 100_000_000_000_000,
        open_swaps: 4,
        ..Default::default()
    };
    assert!(
        risk.check_new_swap(
            &cfg,
            &low_inv,
            SwapDirection::SolToZph,
            LAMPORTS_PER_SOL,
            50_000_000_000_000,
            "id",
            START_TS
        )
        .is_err()
    );

    // Daily non-urgent fee budget blocks non-urgent spend once exhausted,
    // but SECRET_BROADCAST retries ALWAYS bypass daily fee budget!
    assert!(risk.approve_fee_spend(&cfg, cfg.daily_fee_budget_lamports, false, START_TS));
    assert!(
        !risk.approve_fee_spend(&cfg, 1, false, START_TS),
        "non-urgent spend must respect daily budget"
    );
    assert!(
        risk.approve_fee_spend(&cfg, 50_000_000, true, START_TS),
        "secret retry must ignore daily budget"
    );
}

#[test]
fn mk_07_new_3_sponsorship_proof_negatives_and_fail_closed_503() {
    let env = setup_env(50, true);
    let (body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("create_swap"),
        true,
        0,
    );
    let init = env
        .daemon
        .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap();
    let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
    let addrs = terms.addresses(&env.esc_id);
    let maker_fee_rec =
        Pubkey::from_base58(&env.maker_client.wallet_public_solana_address()).unwrap();
    let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, 50).unwrap();
    let vault_req = terms.payout_amount + df + terms.claim_stipend;

    let ctx = SponsorChainContext {
        state_rent_lamports: 3_674_880,
        rent_min_0_lamports: 890_880,
        gas_and_tip_lamports: 1_000_000,
        known_roots: vec![[0xAA; 32]],
        spent_nullifiers: vec![[0x99; 32]],
    };
    let min_fee = ctx.state_rent_lamports + 2 * ctx.rent_min_0_lamports + ctx.gas_and_tip_lamports;

    let mk_req = || SponsorRequest {
        requester_id: "req-1".into(),
        terms: terms.clone(),
        fund_args: TransactArgs {
            proof: [1u8; 128],
            root: [0xAA; 32],
            nf_0: [0x01; 32],
            nf_1: [0x02; 32],
            cm_0: [0x03; 32],
            cm_1: [0x04; 32],
            public_in: 0,
            public_out: vault_req,
            fee: min_fee,
            root_index: 0,
            flags: FLAG_BIND_FEE_RECIPIENT | FLAG_HAS_ADAPTER_DATA_HASH,
            ct_0: [0u8; 89],
            ct_1: [0u8; 89],
            adapter_data_hash: Some(addrs.terms_hash),
        },
        fee_recipient: maker_fee_rec,
        recipient: addrs.vault,
        groth16_proof_valid: true,
    };

    let dep = EscrowDeployment::new(env.esc_id, 50, Pubkey([0x33; 32])).unwrap();
    let mut ctrl = SponsorController::new(maker_fee_rec, dep, 20_000_000, 10_000_000);

    // Every negative check MUST fail closed!
    let mut r = mk_req();
    r.groth16_proof_valid = false;
    assert!(ctrl.verify_request(&r, &ctx).is_err());

    let mut r = mk_req();
    r.fund_args.root = [0xBB; 32];
    assert!(ctrl.verify_request(&r, &ctx).is_err());

    let mut r = mk_req();
    r.fund_args.nf_0 = [0x99; 32];
    assert!(ctrl.verify_request(&r, &ctx).is_err());

    let mut r = mk_req();
    r.fund_args.flags &= !FLAG_BIND_FEE_RECIPIENT;
    assert!(ctrl.verify_request(&r, &ctx).is_err());

    let mut r = mk_req();
    r.fee_recipient = Pubkey([0xFF; 32]);
    assert!(ctrl.verify_request(&r, &ctx).is_err());

    let mut r = mk_req();
    r.recipient = Pubkey([0xEE; 32]);
    assert!(ctrl.verify_request(&r, &ctx).is_err());

    let mut r = mk_req();
    r.fund_args.adapter_data_hash = Some([0xDD; 32]);
    assert!(ctrl.verify_request(&r, &ctx).is_err());

    let mut r = mk_req();
    r.fund_args.public_out = vault_req - 1;
    assert!(ctrl.verify_request(&r, &ctx).is_err());

    let mut r = mk_req();
    r.fund_args.fee = min_fee - 1;
    assert!(ctrl.verify_request(&r, &ctx).is_err());

    // Fail-closed 503 SPONSOR_UNAVAILABLE when no atomic path exists (NEVER non-atomic fallback)
    let valid_req = mk_req();
    let unavail = UnavailableSponsorSubmitter;
    let err = ctrl
        .verify_and_submit(&valid_req, &ctx, b"create", b"fund", None, &unavail)
        .unwrap_err();
    assert_eq!(err.http_status_and_code().0, 503);
    assert_eq!(err.http_status_and_code().1, "SPONSOR_UNAVAILABLE");

    // Simulated Jito atomic bundle with tip in separate tx succeeds
    struct SimJitoBundle;
    impl AtomicBundleSubmitter for SimJitoBundle {
        fn submit_atomic(
            &self,
            _: &[u8],
            _: &[u8],
            tip: Option<&[u8]>,
        ) -> parnote_maker::error::Result<SponsorSubmission> {
            assert!(
                tip.is_some(),
                "Jito tip must live in its own separate bundle tx"
            );
            Ok(SponsorSubmission {
                mode: AtomicSubmissionMode::JitoBundle {
                    tip_lamports: 10_000,
                },
                bundle_or_tx_id: "bundle-atomic-1".into(),
                rent_advanced_lamports: 3_674_880,
            })
        }
    }
    let sub = ctrl
        .verify_and_submit(
            &valid_req,
            &ctx,
            b"create",
            b"fund",
            Some(b"tip-tx"),
            &SimJitoBundle,
        )
        .unwrap();
    assert_eq!(sub.bundle_or_tx_id, "bundle-atomic-1");
}

#[test]
fn mk_08_pow_flood_probe_zero_allocation_and_signed_indicative_quote() {
    let env = setup_env(50, true);
    let clock_api: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut server =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), clock_api).unwrap();
    let base = server.base_url();

    // GET /announcement decodes strictly with parnote-sdk-core
    let ann_resp: Value = ureq::get(&format!("{base}/announcement"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    let ann_wire = hex::decode(ann_resp["announcement_hex"].as_str().unwrap()).unwrap();
    let decoded =
        MakerAnnouncement::verify_with(&ann_wire, &env.esc_id, 50, env.clock.now_utc(), true)
            .unwrap();
    assert_eq!(decoded.deployer_fee_bps, 50);

    // GET /quote/indicative: SOL/ZPH only, strict Ed25519 signature, zero floats
    let ind: Value = ureq::get(&format!("{base}/quote/indicative"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    let payload_jcs = to_jcs_string(&ind["payload"]).unwrap();
    let mut preimage = Vec::from(INDICATIVE_QUOTE_DOMAIN);
    preimage.extend_from_slice(payload_jcs.as_bytes());
    let sig_bytes: [u8; 64] = hex::decode(ind["signature"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let vk =
        VerifyingKey::from_bytes(&env.maker_root.maker_key().verifying_key().to_bytes()).unwrap();
    vk.verify(&preimage, &Signature::from_bytes(&sig_bytes))
        .unwrap();

    // Non-ZPH asset on /quote/indicative MUST return 400
    let bad_ind = ureq::get(&format!("{base}/quote/indicative?asset=zephyr:ZSD")).call();
    assert!(matches!(bad_ind, Err(ureq::Error::Status(400, _))));

    // POST /swap/init?probe=1 MUST allocate ZERO key indices and ZERO pending entries
    for _ in 0..25 {
        let probe: Value = ureq::post(&format!("{base}/swap/init?probe=1"))
            .send_bytes(b"{}")
            .unwrap()
            .into_json()
            .unwrap();
        assert_eq!(probe["probe"], json!(true));
    }
    assert_eq!(env.daemon.pending_count(), 0);
    // Next real allocation is still index 0!
    assert_eq!(
        env.maker_client
            .allocate_swap_key_index(CommonRole::Bob)
            .unwrap(),
        0
    );
    env.maker_client
        .mark_swap_key_abandoned(CommonRole::Bob, 0)
        .unwrap();

    // Reused PoW challenge MUST be rejected 401 POW_INVALID
    let (body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    let _ok = env
        .daemon
        .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap();
    let replay_err = env
        .daemon
        .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap_err();
    assert_eq!(replay_err.http_status_and_code().0, 401);
    assert_eq!(replay_err.http_status_and_code().1, "POW_INVALID");

    // Bad PoW solution MUST fail 401 POW_INVALID without touching pending negotiations
    let mut bad_body = body.clone();
    bad_body["pow"] = json!({ "nonce_hex": "00".repeat(16), "solution_hex": "00".repeat(8) });
    let bad_err = env
        .daemon
        .handle_swap_init(&bad_body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap_err();
    assert_eq!(bad_err.http_status_and_code().0, 401);

    server.stop();
}

#[test]
fn mk_09_100_abandoned_negotiations_recycle_without_hitting_gap_limit() {
    let env = setup_env(50, true);
    // Run 100 abandoned negotiations across 10 waves of 10 (< max_pending 16 < gap_limit 20).
    for wave in 0..10 {
        for i in 0..10 {
            let (body, _) = build_solved_init_body(
                &env,
                "sol_to_zph",
                LAMPORTS_PER_SOL,
                Some("open_swap_public"),
                true,
                (wave * 10 + i) as u32,
            );
            let _ = env
                .daemon
                .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
                .unwrap();
        }
        assert_eq!(env.daemon.pending_count(), 10);
        // Advance past negotiation_ttl_s (45s) -> recycle all 10 indices cleanly
        env.clock.advance(50);
        let recycled = env.daemon.recycle_expired_negotiations(env.clock.now_utc());
        assert_eq!(recycled, 10);
        assert_eq!(env.daemon.pending_count(), 0);
        env.daemon
            .update_reference_feed(5_000_000_000, env.clock.now_utc());
    }

    // After 100 abandoned negotiations, Bob's key index 0 is STILL cleanly reusable!
    let idx0 = env
        .maker_client
        .allocate_swap_key_index(CommonRole::Bob)
        .unwrap();
    assert_eq!(idx0, 0);
    // Simulate a shielded CreateSwap left Unfunded and closed unfunded (no Bob
    // signature history on chain): Bob's index MUST NOT be recorded as evidenced
    // and MUST recycle cleanly back to 0 so seed-only recovery is never stranded.
    env.maker_client
        .mark_swap_key_abandoned(CommonRole::Bob, idx0)
        .unwrap();
    assert_eq!(
        env.maker_client
            .allocate_swap_key_index(CommonRole::Bob)
            .unwrap(),
        0
    );
}

#[test]
fn mk_10_item_9_15m_mempool_watchdog_and_double_grief_charge() {
    let env = setup_env(50, true);
    let (body, _) = build_solved_init_body(
        &env,
        "zph_to_sol",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    let init = env
        .daemon
        .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap();
    let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
    let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
    let taker_poks = env
        .taker_client
        .prove_swap_keys(CommonRole::Bob, ffi_terms)
        .unwrap();
    env.daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init.swap_id_hex.clone(),
                session_token: init.session_token,
                taker_poks: SwapPoksWire {
                    spend_pok_hex: taker_poks.spend_pok_hex,
                    view_pok_hex: taker_poks.view_pok_hex,
                },
            },
            env.clock.now_utc(),
        )
        .unwrap();

    // First sighting in mempool at t=0 -> not yet stalled
    assert!(
        !env.daemon
            .observe_mempool_stall(&init.swap_id_hex, START_TS, false)
            .unwrap()
    );
    // Still unmined at t + 900 s (15 min) -> watchdog fires alert + double grief charge
    assert!(
        env.daemon
            .observe_mempool_stall(&init.swap_id_hex, START_TS + 900, true)
            .unwrap()
    );
    assert!(
        env.daemon.alerts().iter().any(|a| matches!(
            a,
            OperatorAlert::MempoolStall {
                double_spend_seen: true,
                ..
            }
        )),
        "expected MempoolStall alert with double_spend_seen=true"
    );
}

#[test]
fn mk_11_kill_switch_dual_daemon_pause_and_retention_schedule() {
    let env = setup_env(50, true);
    // Start a real swap BEFORE engaging kill switch
    let (body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    let init = env
        .daemon
        .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap();
    let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
    let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
    let taker_poks = env
        .taker_client
        .prove_swap_keys(CommonRole::Alice, ffi_terms)
        .unwrap();
    env.daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init.swap_id_hex.clone(),
                session_token: init.session_token,
                taker_poks: SwapPoksWire {
                    spend_pok_hex: taker_poks.spend_pok_hex,
                    view_pok_hex: taker_poks.view_pok_hex,
                },
            },
            env.clock.now_utc(),
        )
        .unwrap();

    // Engage kill switch -> new quotes & indicative quotes return 503 PAUSED!
    env.daemon.engage_kill_switch("operator test");
    let q_err = env
        .daemon
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            START_TS,
        )
        .unwrap_err();
    assert_eq!(q_err.http_status_and_code().0, 503);
    assert_eq!(q_err.http_status_and_code().1, "PAUSED");

    // Open swap automation STILL runs while kill-switched!
    let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, 50).unwrap();
    env.rpc.state.lock().unwrap().accounts.insert(
        terms.addresses(&env.esc_id).state,
        (
            env.esc_id,
            encode_escrow_full_raw(
                &terms,
                &env.esc_id,
                df,
                Status::Open,
                0,
                START_TS,
                0,
                [0u8; 32],
            ),
        ),
    );
    let step = env
        .daemon
        .step_active_swap(
            &init.swap_id_hex,
            env.wallet.clone(),
            Some(env.wallet.clone()),
            env.clock.now_utc(),
        )
        .unwrap();
    assert_eq!(
        step.action,
        CommonSwapAction::Lock,
        "open swaps MUST continue while kill switch is active"
    );

    // Retention schedule persists 30-day close schedule outside prunable WAL
    let tmp = tempfile::tempdir().unwrap();
    let mut ret = RetentionSchedule::open(tmp.path()).unwrap();
    ret.record_settled(
        "ab".repeat(32),
        Pubkey([9u8; 32]).to_base58(),
        true,
        START_TS,
    )
    .unwrap();
    let ret2 = RetentionSchedule::open(tmp.path()).unwrap();
    assert!(
        ret2.due_for_alice_autoclose(START_TS + 2_591_999)
            .is_empty()
    );
    assert_eq!(ret2.due_for_alice_autoclose(START_TS + 2_592_000).len(), 1);
}

#[test]
fn mk_12_wallet_rpc_hang_recovery_and_failover() {
    struct HungWallet;
    impl HostWalletCallback for HungWallet {
        fn get_chain_tip(&self) -> CommonResult<u64> {
            thread::sleep(Duration::from_millis(400));
            Ok(1)
        }
        fn is_chain_paused(&self) -> CommonResult<bool> {
            Ok(false)
        }
        fn get_receive_address(&self) -> CommonResult<String> {
            Ok("HUNG".into())
        }
        fn estimate_fee(&self, _: u64) -> CommonResult<u64> {
            Ok(1)
        }
        fn send_to_split_address(
            &self,
            _: CommonSplitAddress,
            _: u64,
        ) -> CommonResult<CommonLockReceipt> {
            Err(CommonError::Wallet {
                message: "hung".into(),
            })
        }
        fn check_lock_output(&self, _: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
            Ok(CommonLockVerdict::NotFound)
        }
        fn sweep_split_output(&self, _: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
            Err(CommonError::Wallet {
                message: "hung".into(),
            })
        }
    }

    let clk = Arc::new(SimClock::new(START_TS, 5_555));
    let healthy = Arc::new(SimTargetWallet::new(clk));
    let pool = WalletRpcPool::new(
        vec![
            Arc::new(WalletWorker {
                id: 0,
                wallet: Arc::new(HungWallet),
                two_phase: None,
                healthy: AtomicBool::new(true),
            }),
            Arc::new(WalletWorker {
                id: 1,
                wallet: healthy.clone(),
                two_phase: Some(healthy),
                healthy: AtomicBool::new(true),
            }),
        ],
        Duration::from_millis(80),
    );
    // Worker 0 hangs past 80ms timeout -> automatically fails over to worker 1 and emits WalletWorkerHung alert!
    let tip = pool.get_chain_tip().unwrap();
    assert_eq!(tip, 5_555);
    assert_eq!(pool.healthy_count(), 1);
    assert!(
        pool.take_alerts()
            .iter()
            .any(|a| matches!(a, OperatorAlert::WalletWorkerHung { worker_id: 0, .. }))
    );
}

#[test]
fn mk_13_e2e_sol_zph_and_zph_sol_fee_tiers_0_5_50_and_memo_matrix() {
    // Exercise 0 bps, 5 bps, and 50 (>= 10) bps adapters across BOTH directions and memo ON / OFF / mixed!
    let matrix = [
        (0u16, "sol_to_zph", true, true, true),
        (5u16, "zph_to_sol", true, false, false),
        (50u16, "sol_to_zph", true, true, true),
        (50u16, "zph_to_sol", false, true, false),
    ];

    for (bps, dir, maker_opt, taker_opt, expect_memo) in matrix {
        let env = setup_env(bps, maker_opt);
        let (body, _) = build_solved_init_body(
            &env,
            dir,
            LAMPORTS_PER_SOL,
            Some("open_swap_public"),
            taker_opt,
            0,
        );
        let init = env
            .daemon
            .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
            .unwrap();
        assert_eq!(init.include_oracle_memo, expect_memo);
        assert_eq!(init.oracle_memo.is_some(), expect_memo);

        let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
        let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
        let (taker_role, maker_role, taker_prof) = if dir == "sol_to_zph" {
            (
                CommonRole::Alice,
                CommonRole::Bob,
                CommonT0Profile::Standard,
            )
        } else {
            (
                CommonRole::Bob,
                CommonRole::Alice,
                CommonT0Profile::Standard,
            )
        };
        let _ = maker_role;

        // Taker verifies maker's PoKs + terms & opens its own session
        let maker_poks = parnote_ffi_common::types::CommonPartyPoks {
            spend_pok_hex: init.maker_poks.spend_pok_hex.clone(),
            view_pok_hex: init.maker_poks.view_pok_hex.clone(),
        };
        let tok = env
            .taker_client
            .check_agreed_terms(
                taker_role,
                ffi_terms.clone(),
                maker_poks,
                taker_prof,
                env.clock.target_tip(),
            )
            .unwrap();
        let taker_poks = env
            .taker_client
            .prove_swap_keys(taker_role, ffi_terms.clone())
            .unwrap();
        let taker_sess = env
            .taker_client
            .open_swap_session(
                CommonCreateSwapParams {
                    role: taker_role,
                    terms: ffi_terms,
                    key_index: 0,
                    opening: (taker_role == CommonRole::Alice)
                        .then_some(CommonOpeningKind::OpenSwapPublic),
                    t0_profile: taker_prof,
                    target_destination: "TAKER_ZPH".into(),
                    settle_destination: env.taker_client.wallet_public_solana_address(),
                    wal_path: None,
                    head_path: None,
                    settle_shielded: false,
                    forbid_main_account_linkage: Some(false),
                    checked_terms_token: tok,
                    include_oracle_memo: init.include_oracle_memo,
                    oracle_memo: init.oracle_memo.clone(),
                },
                None,
                None,
            )
            .unwrap();

        env.daemon
            .handle_swap_confirm(
                SwapConfirmRequest {
                    swap_id_hex: init.swap_id_hex.clone(),
                    session_token: init.session_token,
                    taker_poks: SwapPoksWire {
                        spend_pok_hex: taker_poks.spend_pok_hex,
                        view_pok_hex: taker_poks.view_pok_hex,
                    },
                },
                env.clock.now_utc(),
            )
            .unwrap();

        // OR-01 co-sign check: maker MUST refuse cancel_mutual containing an SPL Memo v2 instruction!
        let addrs = terms.addresses(&env.esc_id);
        let cancel_ix = eix::cancel_mutual(
            &EscrowDeployment::new(
                env.esc_id,
                bps,
                if bps == 0 {
                    well_known::SYSTEM_PROGRAM
                } else {
                    Pubkey([0x33; 32])
                },
            )
            .unwrap(),
            &terms,
            &addrs,
        );
        let dummy_memo = OracleMemo::new("ZPH", addrs.state, 100_000_000, 100_000_000).unwrap();
        let bad_msg = Message::compile_v0(
            &address(&env.taker_root.solana_main_account()),
            &with_budget_explicit_price(&[cancel_ix, dummy_memo.to_instruction()], 35_000, 100),
            &[],
            [0u8; 32],
        )
        .unwrap();
        assert!(
            env.daemon
                .handle_cosign(
                    &init.swap_id_hex,
                    "cancel_mutual",
                    CommonCosignRequest {
                        message_bytes: bad_msg.serialize(),
                        max_fee_lamports: 100_000,
                        conflicting_self_spend_confirmations: Some(20),
                    },
                )
                .is_err(),
            "maker must refuse co-signing cancel_mutual carrying SPL Memo v2"
        );

        // Drive complete atomic swap lifecycle to Done for BOTH parties!
        for round in 0..24 {
            let s_taker = taker_sess
                .step(env.wallet.clone(), Some(env.wallet.clone()))
                .unwrap();
            let s_maker = env
                .daemon
                .step_active_swap(
                    &init.swap_id_hex,
                    env.wallet.clone(),
                    Some(env.wallet.clone()),
                    env.clock.now_utc(),
                )
                .unwrap();

            // Advance target confirmations and tip once lock appears
            let split_keys: Vec<String> =
                env.wallet.locked.lock().unwrap().keys().cloned().collect();
            for sk in split_keys {
                env.wallet.set_confs(&sk, 30);
            }
            env.clock.set_tip(1_000 + (round + 1) * 5);
            env.clock.advance(60);

            if matches!(s_taker.action, CommonSwapAction::Done { .. })
                && matches!(s_maker.action, CommonSwapAction::Done { .. })
            {
                break;
            }
        }

        // Verify SPL Memo v2 presence/absence on landed set_ready and claim txs!
        let recorded = env.rpc.state.lock().unwrap().recorded_txs.clone();
        let mut saw_set_ready = false;
        let mut saw_claim = false;
        for wire in &recorded {
            let dec = decode_transaction(wire).unwrap();
            let has_memo = dec.instructions.iter().any(|ix| {
                dec.static_keys[ix.program_id_index as usize] == well_known::spl_memo_v2()
            });
            for ix in &dec.instructions {
                if dec.static_keys[ix.program_id_index as usize] == env.esc_id
                    && !ix.data.is_empty()
                {
                    match EscrowIxKind::from_disc(ix.data[0]) {
                        Some(EscrowIxKind::SetReady) => {
                            saw_set_ready = true;
                            assert_eq!(
                                has_memo, expect_memo,
                                "set_ready memo mismatch for bps={bps} dir={dir}"
                            );
                        }
                        Some(EscrowIxKind::Claim) => {
                            saw_claim = true;
                            assert_eq!(
                                has_memo, expect_memo,
                                "claim memo mismatch for bps={bps} dir={dir}"
                            );
                        }
                        _ => {
                            assert!(!has_memo, "non-set_ready/claim tx must NEVER carry memo");
                        }
                    }
                }
            }
        }
        assert!(
            saw_set_ready && saw_claim,
            "swap bps={bps} dir={dir} must complete set_ready and claim"
        );
    }
}

#[test]
fn mk_14_stale_feed_503_quote_tolerance_drift_and_float_rejection() {
    let env = setup_env(50, true);
    // Feed age > max_feed_age_s (30s) -> 503 PRICE_STALE
    env.clock.advance(40);
    let err = env
        .daemon
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            env.clock.now_utc(),
        )
        .unwrap_err();
    assert_eq!(err.http_status_and_code().0, 503);
    assert_eq!(err.http_status_and_code().1, "PRICE_STALE");

    // Fresh feed, issue quote, then move feed by 5% (> 75 bps tolerance) -> 503 PRICE_STALE on init
    env.daemon
        .update_reference_feed(5_000_000_000, env.clock.now_utc());
    let (body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    env.daemon
        .update_reference_feed(5_500_000_000, env.clock.now_utc());
    let drift_err = env
        .daemon
        .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap_err();
    assert_eq!(drift_err.http_status_and_code().0, 503);
    assert_eq!(drift_err.http_status_and_code().1, "PRICE_STALE");

    // Floating-point number anywhere in request JSON MUST fail closed 400 INVALID_REQUEST
    let mut float_body = body;
    float_body["extra_float"] = json!(1.25);
    let f_err = env
        .daemon
        .handle_swap_init(
            &float_body,
            env.clock.now_utc(),
            env.clock.target_tip(),
            None,
        )
        .unwrap_err();
    assert_eq!(f_err.http_status_and_code().0, 400);
    assert_eq!(f_err.http_status_and_code().1, "INVALID_REQUEST");
}

#[test]
fn mk_13b_shielded_opening_create_swap_fund_from_pool_and_settle() {
    let env = setup_env(50, true);
    let (body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("create_swap"),
        true,
        0,
    );
    let init = env
        .daemon
        .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
        .unwrap();
    assert!(init.include_oracle_memo);
    let terms_bytes = hex::decode(&init.terms_hex).unwrap();
    let terms = SwapTerms::from_bytes(&terms_bytes).unwrap();
    let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
    let maker_poks = parnote_ffi_common::types::CommonPartyPoks {
        spend_pok_hex: init.maker_poks.spend_pok_hex.clone(),
        view_pok_hex: init.maker_poks.view_pok_hex.clone(),
    };
    let tok = env
        .taker_client
        .check_agreed_terms(
            CommonRole::Alice,
            ffi_terms.clone(),
            maker_poks,
            CommonT0Profile::Standard,
            env.clock.target_tip(),
        )
        .unwrap();
    let taker_poks = env
        .taker_client
        .prove_swap_keys(CommonRole::Alice, ffi_terms.clone())
        .unwrap();
    let taker_sess = env
        .taker_client
        .open_swap_session(
            CommonCreateSwapParams {
                role: CommonRole::Alice,
                terms: ffi_terms,
                key_index: 0,
                opening: Some(CommonOpeningKind::CreateSwapShielded),
                t0_profile: CommonT0Profile::Standard,
                target_destination: "TAKER_ZPH".into(),
                settle_destination: env.taker_client.wallet_public_solana_address(),
                wal_path: None,
                head_path: None,
                settle_shielded: false,
                forbid_main_account_linkage: Some(false),
                checked_terms_token: tok,
                include_oracle_memo: init.include_oracle_memo,
                oracle_memo: init.oracle_memo.clone(),
            },
            None,
            None,
        )
        .unwrap();
    env.daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init.swap_id_hex.clone(),
                session_token: init.session_token,
                taker_poks: SwapPoksWire {
                    spend_pok_hex: taker_poks.spend_pok_hex,
                    view_pok_hex: taker_poks.view_pok_hex,
                },
            },
            env.clock.now_utc(),
        )
        .unwrap();

    // Step 1: Alice posts CreateSwap (Unfunded)
    let _ = taker_sess
        .step(env.wallet.clone(), Some(env.wallet.clone()))
        .unwrap();
    let addrs = terms.addresses(&env.esc_id);
    {
        let st = env.rpc.state.lock().unwrap();
        let (_, raw) = st.accounts.get(&addrs.state).expect("CreateSwap state");
        assert_eq!(raw[2], Status::Unfunded as u8);
    }

    // Step 2: Simulate shielded FundSwapFromPool funding the Unfunded escrow -> Open
    let dummy_args = TransactArgs {
        proof: [1u8; 128],
        root: [0x01; 32],
        nf_0: [0x02; 32],
        nf_1: [0x03; 32],
        cm_0: [0x04; 32],
        cm_1: [0x05; 32],
        public_in: 0,
        public_out: terms.payout_amount + 5_000_000 + terms.claim_stipend,
        fee: 0,
        flags: FLAG_HAS_ADAPTER_DATA_HASH | FLAG_BIND_FEE_RECIPIENT,
        root_index: 0,
        ct_0: [0u8; 89],
        ct_1: [0u8; 89],
        adapter_data_hash: Some(addrs.terms_hash),
    };
    let pool_accounts =
        parnote_sdk_core::pool::PoolAccounts::new(Pubkey([0x11; 32]), Pubkey([0x12; 32]));
    let payer = address(&env.taker_root.solana_main_account());
    let fund_ix = eix::fund_swap_from_pool(
        &EscrowDeployment::new(env.esc_id, 50, Pubkey([0x33; 32])).unwrap(),
        &pool_accounts,
        &payer,
        &addrs,
        &dummy_args,
        &payer,
    )
    .unwrap();
    let msg = Message::compile_v0(&payer, &[fund_ix], &[], [0u8; 32]).unwrap();
    let mut tx_wire = vec![1u8];
    tx_wire.extend_from_slice(&[0x77u8; 64]);
    tx_wire.extend_from_slice(&msg.serialize());
    env.rpc.apply_tx(&tx_wire);
    {
        let st = env.rpc.state.lock().unwrap();
        let (_, raw) = st.accounts.get(&addrs.state).unwrap();
        assert_eq!(raw[2], Status::Open as u8);
    }

    // Step 3: Drive remaining shielded-opened swap to completion (Lock -> SetReady -> Claim -> Settle)
    for round in 0..24 {
        let s_taker = taker_sess
            .step(env.wallet.clone(), Some(env.wallet.clone()))
            .unwrap();
        let s_maker = env
            .daemon
            .step_active_swap(
                &init.swap_id_hex,
                env.wallet.clone(),
                Some(env.wallet.clone()),
                env.clock.now_utc(),
            )
            .unwrap();
        let split_keys: Vec<String> = env.wallet.locked.lock().unwrap().keys().cloned().collect();
        for sk in split_keys {
            env.wallet.set_confs(&sk, 30);
        }
        env.clock.set_tip(1_000 + (round + 1) * 5);
        env.clock.advance(60);
        if matches!(s_taker.action, CommonSwapAction::Done { .. })
            && matches!(s_maker.action, CommonSwapAction::Done { .. })
        {
            break;
        }
    }

    let recorded = env.rpc.state.lock().unwrap().recorded_txs.clone();
    let mut saw_create = false;
    let mut saw_fund = false;
    let mut saw_set_ready = false;
    let mut saw_claim = false;
    for wire in &recorded {
        let dec = decode_transaction(wire).unwrap();
        let has_memo = dec
            .instructions
            .iter()
            .any(|ix| dec.static_keys[ix.program_id_index as usize] == well_known::spl_memo_v2());
        for ix in &dec.instructions {
            if dec.static_keys[ix.program_id_index as usize] == env.esc_id && !ix.data.is_empty() {
                match EscrowIxKind::from_disc(ix.data[0]) {
                    Some(EscrowIxKind::CreateSwap) => {
                        saw_create = true;
                        assert!(!has_memo);
                    }
                    Some(EscrowIxKind::FundSwapFromPool) => {
                        saw_fund = true;
                        assert!(!has_memo);
                    }
                    Some(EscrowIxKind::SetReady) => {
                        saw_set_ready = true;
                        assert!(has_memo);
                    }
                    Some(EscrowIxKind::Claim) => {
                        saw_claim = true;
                        assert!(has_memo);
                    }
                    _ => {}
                }
            }
        }
    }
    assert!(saw_create && saw_fund && saw_set_ready && saw_claim);
}
