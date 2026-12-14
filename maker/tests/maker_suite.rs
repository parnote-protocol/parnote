// SPDX-License-Identifier: AGPL-3.0-or-later
//! Comprehensive automated test matrix `MK-01`..`MK-14`, `OR-01`, and full
//! `SOL <-> ZPH` public & shielded E2E across `0`, `5`, and `50` bps adapters
//! with bilateral `ADR-005` memo ON / OFF / mixed.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpStream,
    os::unix::{fs::PermissionsExt, net::UnixStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::Duration,
};

use ark_bn254::{Bn254, Fr};
use ark_groth16::Groth16;
use ark_relations::{
    lc,
    r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError, Variable},
};
use ed25519_dalek::{Signature, Signer, Verifier, VerifyingKey};
use parnote_ffi_common::{
    callbacks::{
        HostClockCallback, HostHttpTransportCallback, HostWalHeadStore, HostWalletCallback,
        HostWalletTwoPhaseCallback,
    },
    client::CommonClient,
    error::{CommonError, CommonResult},
    types::{
        CommonBuiltLock, CommonClientConfig, CommonCosignRequest, CommonCreateSwapParams,
        CommonDevnetPinsConfig, CommonEndpointConfig, CommonHttpHeader, CommonHttpResponse,
        CommonLockCheckRequest, CommonLockReceipt, CommonLockVerdict, CommonOpeningKind,
        CommonOwnOutgoing, CommonRole, CommonSplitAddress, CommonSwapAction, CommonSweepReceipt,
        CommonSweepRequest, CommonT0Profile, CommonUserConfirmation,
    },
};
use parnote_maker::{
    assets::SplitAssetRegistry,
    background::{feed_refresh_interval, spawn_periodic},
    config::{AssetConfig, DEFAULT_MAKER_BOB_LOCK_MARGIN_S, MakerConfig, ReserveRatioPolicy},
    engine::{
        INIT_HINT_MAX_AGE, MakerDaemon, SwapConfirmRequest, SwapPoksWire, cosign_auth_preimage,
    },
    error::{MakerError, OperatorAlert},
    http_api::{ApiClockAndTip, MakerAdminServer, MakerHttpServer},
    jcs::to_jcs_string,
    lease::SingleWriterLease,
    pow::solve_pow,
    pricing::{FEED_REGIME_CONFIRM_SAMPLES, FeedUpdate, INDICATIVE_QUOTE_DOMAIN, SwapDirection},
    retention::RetentionSchedule,
    risk::{
        GLOBAL_SIGUSR1_KILL_SWITCH, InventorySnapshot, RiskController, reset_sigusr1_kill_switch,
        urgent_fee_cap,
    },
    sponsor::{
        ArkGroth16Verifier, HttpJitoBundleSubmitter, SponsorChainContext, SponsorController,
        SponsorRequest, UnavailableSponsorSubmitter,
    },
    wallet_pool::{WalletRpcPool, WalletWorker},
};
use parnote_sdk_core::{
    consts::{FLAG_BIND_FEE_RECIPIENT, FLAG_HAS_ADAPTER_DATA_HASH, LAMPORTS_PER_SOL},
    crypto::bn254::{fr_from_be, pack_amounts},
    escrow::{
        Status, SwapTerms,
        ix::{self as eix, EscrowDeployment, EscrowIxKind},
    },
    keys::{WalletRoot, address},
    mirror::registry::MakerAnnouncement,
    platform::native::OsRng,
    pool::{ExtInputs, PoolAccounts, TransactArgs, ext_hash},
    prover::encoding::proof_to_128,
    solana::{
        compute_budget::with_budget_explicit_price,
        message::{AccountMeta, Instruction, Message, Transaction, decode_transaction},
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
    drop_close_settled: bool,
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
    b[332..336].copy_from_slice(&terms.integrator_id.to_le_bytes());
    b[336..344].copy_from_slice(&t_claim_deadline.to_le_bytes());
    b[344..376].copy_from_slice(&revealed);
    b[384..400].copy_from_slice(&terms.asset_chain_tag.0);
    b
}

fn shrink_full_to_settled(full: &[u8], settled_at: i64) -> Vec<u8> {
    let mut s = vec![0u8; 220];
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
    s[216..220].copy_from_slice(&full[332..336]); // integrator_id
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

    /// Advances the simulated cluster without landing a transaction (time
    /// passing while a client waits on another chain).
    fn advance_blocks(&self, n: u64) {
        let mut st = self.state.lock().unwrap();
        st.slot += n;
        st.block_height += n;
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
                Some(EscrowIxKind::OpenSwapPublic) if ix.data.len() >= 309 => {
                    if let Ok(terms) = SwapTerms::from_bytes(&ix.data[1..309]) {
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
                Some(EscrowIxKind::CreateSwap) if ix.data.len() >= 309 => {
                    if let Ok(terms) = SwapTerms::from_bytes(&ix.data[1..309]) {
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
                Some(EscrowIxKind::CloseSettledState) if !st.drop_close_settled => {
                    let state_pk = dec.static_keys[ix.accounts[0] as usize];
                    st.accounts.remove(&state_pk);
                    st.balances.insert(state_pk, 0);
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
                    } else if pk == well_known::sysvar_last_restart_slot() {
                        // `LastRestartSlot` (no restart): read atomically with the escrow view.
                        values.push(json!({
                            "data": [b64_enc(&0u64.to_le_bytes()), "base64"],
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
                let filters = params
                    .get(1)
                    .and_then(|o| o.get("filters"))
                    .and_then(|f| f.as_array())
                    .cloned()
                    .unwrap_or_default();
                let mut size_f: Option<usize> = None;
                let mut memcmp_f: Option<(usize, Vec<u8>)> = None;
                for f in filters {
                    if let Some(sz) = f.get("dataSize").and_then(|x| x.as_u64()) {
                        size_f = Some(sz as usize);
                    }
                    if let Some(mc) = f.get("memcmp") {
                        let off = mc["offset"].as_u64().unwrap() as usize;
                        let bytes = bs58::decode(mc["bytes"].as_str().unwrap())
                            .into_vec()
                            .unwrap();
                        memcmp_f = Some((off, bytes));
                    }
                }
                let vals: Vec<Value> = st
                    .accounts
                    .iter()
                    .filter(|(_, (o, d))| {
                        if *o != st.escrow_program {
                            return false;
                        }
                        if let Some(sz) = size_f
                            && d.len() != sz
                        {
                            return false;
                        }
                        if let Some((off, ref needle)) = memcmp_f
                            && (d.len() < off + needle.len()
                                || &d[off..off + needle.len()] != needle.as_slice())
                        {
                            return false;
                        }
                        true
                    })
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
        _asset_type: String,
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
        _asset_type: String,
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
    fn own_outgoing_to_split(
        &self,
        split: CommonSplitAddress,
        _asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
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

/// Serializes every test of this suite: `GLOBAL_SIGUSR1_KILL_SWITCH` is a
/// process-wide latch, so a test that raises it would otherwise pause daemons
/// of tests running in parallel. Also clears the latch for the caller.
fn serial_test() -> std::sync::MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    let guard = SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    reset_sigusr1_kill_switch();
    guard
}

fn setup_env(deployer_fee_bps: u16, maker_memo_opt_in: bool) -> TestEnv {
    setup_env_with(deployer_fee_bps, maker_memo_opt_in, |_| {})
}

fn setup_env_with(
    deployer_fee_bps: u16,
    maker_memo_opt_in: bool,
    tweak: impl FnOnce(&mut MakerConfig),
) -> TestEnv {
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
    tweak(&mut cfg);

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
    daemon
        .update_reference_feed(5_000_000_000, START_TS)
        .unwrap(); // 50 ZPH/SOL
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
        "signed_quote": q.signed_quote,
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
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_01_and_mk_02_wal_restart_and_wal_head_rollback_alert() {
    let _serial = serial_test();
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
            env.clock.target_tip(),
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
    let _serial = serial_test();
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
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_04_new_1_alice_ready_restart_manual_confirmation_alert() {
    let _serial = serial_test();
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
            env.clock.target_tip(),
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
    let _serial = serial_test();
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
        target_available_atomic: std::collections::BTreeMap::from([(
            "zephyr:ZPH".to_string(),
            100_000_000_000_000u64,
        )]),
        open_swaps: 4,
        ..Default::default()
    };
    assert!(
        risk.check_new_swap(
            &cfg,
            &low_inv,
            "zephyr:ZPH",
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

#[derive(Clone)]
struct SevenPublicTestCircuit {
    publics: [Fr; 7],
}

impl ConstraintSynthesizer<Fr> for SevenPublicTestCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        for p in self.publics {
            let v = cs.new_input_variable(|| Ok(p))?;
            cs.enforce_constraint(lc!() + v, lc!() + Variable::One, lc!() + v)?;
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn build_sponsor_txs_with_real_groth16(
    pk: &ark_groth16::ProvingKey<Bn254>,
    dep: &EscrowDeployment,
    pool_accounts: &PoolAccounts,
    maker_payer: &Pubkey,
    fee_recipient: &Pubkey,
    terms: &SwapTerms,
    mut args: TransactArgs,
    corrupt_proof: bool,
    attach_memo: bool,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let addrs = terms.addresses(&dep.program_id);
    let eh = ext_hash(&ExtInputs {
        program_id: &pool_accounts.program_id,
        flags: args.flags,
        depositor: maker_payer,
        recipient: &addrs.vault,
        fee_recipient,
        adapter_data_hash: Some(&addrs.terms_hash),
        public_in: 0,
        public_out: args.public_out,
        fee: args.fee,
        ct_0: &args.ct_0,
        ct_1: &args.ct_1,
    })
    .unwrap();
    let packed = pack_amounts(args.public_in, args.public_out, args.fee);
    let pubs_be = [
        args.root, args.nf_0, args.nf_1, args.cm_0, args.cm_1, packed, eh,
    ];
    let pubs_fr: [Fr; 7] = pubs_be
        .iter()
        .map(|b| fr_from_be(b).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let proof = Groth16::<Bn254>::create_random_proof_with_reduction(
        SevenPublicTestCircuit { publics: pubs_fr },
        pk,
        &mut OsRng,
    )
    .unwrap();
    let mut proof_bytes = proof_to_128(&proof);
    if corrupt_proof {
        proof_bytes[127] ^= 0x01;
    }
    args.proof = proof_bytes;

    let create_ix = eix::create_swap(dep, maker_payer, terms, &addrs);
    let mut create_ixs = with_budget_explicit_price(&[create_ix], 50_000, 100);
    if attach_memo {
        let m = OracleMemo::new("ZPH", addrs.state, 100_000_000, 100_000_000).unwrap();
        create_ixs.push(m.to_instruction());
    }
    let msg1 = Message::compile_v0(maker_payer, &create_ixs, &[], [0x44; 32]).unwrap();
    let tx1 = Transaction::unsigned(msg1).serialize();

    let fund_ix = eix::fund_swap_from_pool(
        dep,
        pool_accounts,
        maker_payer,
        &addrs,
        &args,
        fee_recipient,
    )
    .unwrap();
    let fund_ixs = with_budget_explicit_price(&[fund_ix], 200_000, 100);
    let msg2 = Message::compile_v0(maker_payer, &fund_ixs, &[], [0x44; 32]).unwrap();
    let tx2 = Transaction::unsigned(msg2).serialize();

    // Separate Jito tip tx (SystemProgram transfer = disc 2u32 LE + amount u64 LE)
    let mut tip_data = Vec::with_capacity(12);
    tip_data.extend_from_slice(&2u32.to_le_bytes());
    tip_data.extend_from_slice(&10_000u64.to_le_bytes());
    let tip_ix = Instruction {
        program_id: well_known::SYSTEM_PROGRAM,
        accounts: vec![
            AccountMeta::writable(*maker_payer, true),
            AccountMeta::writable(Pubkey([0x77; 32]), false),
        ],
        data: tip_data,
    };
    let msg_tip = Message::compile_v0(maker_payer, &[tip_ix], &[], [0x44; 32]).unwrap();
    let tx_tip = Transaction::unsigned(msg_tip).serialize();

    (tx1, tx2, tx_tip)
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_07_new_3_sponsorship_proof_negatives_and_fail_closed_503() {
    let _serial = serial_test();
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
    let maker_payer = address(&env.maker_root.solana_main_account());
    let maker_fee_rec = maker_payer;
    let pool_prog = Pubkey([0x11; 32]);
    let root_history = Pubkey([0x12; 32]);
    let pool_accounts = PoolAccounts::new(pool_prog, root_history);
    let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, 50).unwrap();
    let vault_req = terms.payout_amount + df + terms.claim_stipend;

    let pk = Groth16::<Bn254>::generate_random_parameters_with_reduction(
        SevenPublicTestCircuit {
            publics: [Fr::from(0u64); 7],
        },
        &mut OsRng,
    )
    .unwrap();
    let vk = pk.vk.clone();
    let verifier = Arc::new(ArkGroth16Verifier::from_verifying_key(&vk));

    let ctx = SponsorChainContext {
        pool_program_id: pool_prog,
        root_history,
        frozen_alt_key: None,
        state_rent_lamports: 3_674_880,
        rent_min_0_lamports: 890_880,
        gas_and_tip_lamports: 1_000_000,
        known_roots: vec![[0x01; 32]],
        spent_nullifiers: vec![[0x09; 32]],
        recent_blockhashes: vec![[0x44; 32]],
    };
    let min_fee =
        ctx.state_rent_lamports + 2 * ctx.rent_min_0_lamports + ctx.gas_and_tip_lamports + 100;

    let dep = EscrowDeployment::new(env.esc_id, 50, Pubkey([0x33; 32])).unwrap();
    let mut ctrl = SponsorController::new(
        maker_payer,
        maker_fee_rec,
        dep,
        20_000_000,
        10_000_000,
        Some(verifier),
    );
    let lease_dir = tempfile::tempdir().unwrap();
    ctrl.enable_persistence(lease_dir.path()).unwrap();

    let base_args = || TransactArgs {
        proof: [0u8; 128],
        root: [0x01; 32],
        nf_0: [0x02; 32],
        nf_1: [0x03; 32],
        cm_0: [0x04; 32],
        cm_1: [0x05; 32],
        public_in: 0,
        public_out: vault_req,
        fee: min_fee,
        root_index: 0,
        flags: FLAG_BIND_FEE_RECIPIENT | FLAG_HAS_ADAPTER_DATA_HASH,
        ct_0: [0u8; 89],
        ct_1: [0u8; 89],
        adapter_data_hash: Some(addrs.terms_hash),
    };

    // Negative 1: Corrupted Groth16 proof MUST fail cryptographic pairing check!
    let (tx1, tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        base_args(),
        true,
        false,
    );
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-1".into(),
                create_swap_wire: tx1,
                fund_swap_wire: tx2,
                tip_tx_wire: Some(tip),
            },
            &ctx
        )
        .is_err()
    );

    // Negative 2: SPL Memo v2 inside sponsored create_swap MUST fail!
    let (tx1, tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        base_args(),
        false,
        true,
    );
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-1".into(),
                create_swap_wire: tx1,
                fund_swap_wire: tx2,
                tip_tx_wire: Some(tip),
            },
            &ctx
        )
        .is_err()
    );

    // Negative 3: Unknown root
    let mut bad = base_args();
    bad.root = [0x0B; 32];
    let (tx1, tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        bad,
        false,
        false,
    );
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-1".into(),
                create_swap_wire: tx1,
                fund_swap_wire: tx2,
                tip_tx_wire: Some(tip),
            },
            &ctx
        )
        .is_err()
    );

    // Negative 4: Spent nullifier
    let mut bad = base_args();
    bad.nf_0 = [0x09; 32];
    let (tx1, tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        bad,
        false,
        false,
    );
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-1".into(),
                create_swap_wire: tx1,
                fund_swap_wire: tx2,
                tip_tx_wire: Some(tip),
            },
            &ctx
        )
        .is_err()
    );

    // Negative 5: bind_fee_recipient == 0
    let mut bad = base_args();
    bad.flags &= !FLAG_BIND_FEE_RECIPIENT;
    let (tx1, tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        bad,
        false,
        false,
    );
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-1".into(),
                create_swap_wire: tx1,
                fund_swap_wire: tx2,
                tip_tx_wire: Some(tip),
            },
            &ctx
        )
        .is_err()
    );

    // Negative 6: Wrong fee_recipient
    let (tx1, tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &Pubkey([0xFF; 32]),
        &terms,
        base_args(),
        false,
        false,
    );
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-1".into(),
                create_swap_wire: tx1,
                fund_swap_wire: tx2,
                tip_tx_wire: Some(tip),
            },
            &ctx
        )
        .is_err()
    );

    // Negative 7: public_out < vault_required
    let mut bad = base_args();
    bad.public_out = vault_req - 1;
    let (tx1, tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        bad,
        false,
        false,
    );
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-1".into(),
                create_swap_wire: tx1,
                fund_swap_wire: tx2,
                tip_tx_wire: Some(tip),
            },
            &ctx
        )
        .is_err()
    );

    // Negative 8: fee below live-rent minimum
    let mut bad = base_args();
    bad.fee = ctx.state_rent_lamports;
    let (tx1, tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        bad,
        false,
        false,
    );
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-1".into(),
                create_swap_wire: tx1,
                fund_swap_wire: tx2,
                tip_tx_wire: Some(tip),
            },
            &ctx
        )
        .is_err()
    );

    // Valid real Groth16 + valid Solana wire transactions!
    let (tx1, tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        base_args(),
        false,
        false,
    );
    let valid_req = SponsorRequest {
        requester_id: "req-1".into(),
        create_swap_wire: tx1,
        fund_swap_wire: tx2,
        tip_tx_wire: Some(tip),
    };

    // Fail-closed 503 SPONSOR_UNAVAILABLE when no atomic path exists
    let unavail = UnavailableSponsorSubmitter;
    let err = ctrl
        .verify_and_submit(&valid_req, &ctx, &unavail, START_TS)
        .unwrap_err();
    assert_eq!(err.http_status_and_code().0, 503);
    assert_eq!(err.http_status_and_code().1, "SPONSOR_UNAVAILABLE");
    assert_eq!(ctrl.outstanding_global_rent, 0);

    // Real HttpJitoBundleSubmitter against a local mock Jito JSON-RPC server
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let jito_addr = listener.local_addr().unwrap();
    let jito_thread = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf);
        let resp_body = r#"{"jsonrpc":"2.0","id":1,"result":"bundle-jito-real-1"}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
            resp_body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
    });
    let jito = HttpJitoBundleSubmitter::new(
        format!("http://{jito_addr}"),
        Duration::from_secs(5),
        ctx.state_rent_lamports,
        10_000,
    );
    let sub = ctrl
        .verify_and_submit(&valid_req, &ctx, &jito, START_TS)
        .unwrap();
    jito_thread.join().unwrap();
    assert_eq!(sub.bundle_or_tx_id, "bundle-jito-real-1");
    assert_eq!(ctrl.outstanding_global_rent, ctx.state_rent_lamports);

    // Lease persists across restart and releases cleanly on swap settlement!
    let mut ctrl2 = SponsorController::new(
        maker_payer,
        maker_fee_rec,
        dep,
        20_000_000,
        10_000_000,
        None,
    );
    ctrl2.enable_persistence(lease_dir.path()).unwrap();
    assert_eq!(ctrl2.outstanding_global_rent, ctx.state_rent_lamports);
    assert!(ctrl2.release_swap_lease(&init.swap_id_hex).unwrap());
    assert_eq!(ctrl2.outstanding_global_rent, 0);
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_08_pow_flood_probe_zero_allocation_and_signed_indicative_quote() {
    let _serial = serial_test();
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
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_09_100_abandoned_negotiations_recycle_without_hitting_gap_limit() {
    let _serial = serial_test();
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
            .update_reference_feed(5_000_000_000, env.clock.now_utc())
            .unwrap();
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
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_10_item_9_15m_mempool_watchdog_and_double_grief_charge() {
    let _serial = serial_test();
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
            env.clock.target_tip(),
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
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_11_kill_switch_dual_daemon_pause_and_retention_schedule() {
    let _serial = serial_test();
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
            env.clock.target_tip(),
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
    let _serial = serial_test();
    struct HungWallet {
        send_calls: Arc<AtomicUsize>,
    }
    impl HostWalletCallback for HungWallet {
        fn get_chain_tip(&self) -> CommonResult<u64> {
            thread::sleep(Duration::from_millis(250));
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
            _: String,
            _: u64,
        ) -> CommonResult<CommonLockReceipt> {
            self.send_calls.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(250));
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
    impl HostWalletTwoPhaseCallback for HungWallet {
        fn build_split_lock(
            &self,
            _: CommonSplitAddress,
            _: String,
            _: u64,
        ) -> CommonResult<Option<CommonBuiltLock>> {
            self.send_calls.fetch_add(1, Ordering::SeqCst);
            thread::sleep(Duration::from_millis(250));
            Ok(None)
        }
        fn relay_lock(&self, _: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
            thread::sleep(Duration::from_millis(250));
            Err(CommonError::Wallet {
                message: "hung".into(),
            })
        }
        fn own_outgoing_to_split(
            &self,
            _: CommonSplitAddress,
            _: String,
        ) -> CommonResult<CommonOwnOutgoing> {
            Ok(CommonOwnOutgoing::NotFound)
        }
        fn sweep_confirmed(&self, _: Vec<String>, _: u32) -> CommonResult<Option<String>> {
            Ok(None)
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

    let clk = Arc::new(SimClock::new(START_TS, 5_555));
    let healthy = Arc::new(SimTargetWallet::new(clk));
    let hung = Arc::new(HungWallet {
        send_calls: Arc::new(AtomicUsize::new(0)),
    });

    // Mixed pool where a worker lacks two_phase MUST be rejected!
    assert!(
        WalletRpcPool::try_new(
            vec![Arc::new(WalletWorker {
                id: 99,
                wallet: hung.clone(),
                two_phase: None,
                healthy: AtomicBool::new(true),
            })],
            Duration::from_millis(80),
        )
        .is_err()
    );

    let pool = WalletRpcPool::try_new(
        vec![
            Arc::new(WalletWorker {
                id: 0,
                wallet: hung.clone(),
                two_phase: Some(hung.clone()),
                healthy: AtomicBool::new(true),
            }),
            Arc::new(WalletWorker {
                id: 1,
                wallet: healthy.clone(),
                two_phase: Some(healthy.clone()),
                healthy: AtomicBool::new(true),
            }),
        ],
        Duration::from_millis(80),
    )
    .unwrap();
    // Read-only call: worker 0 hangs past 80ms timeout -> automatically fails over to worker 1 and emits WalletWorkerHung alert!
    let tip = pool.get_chain_tip().unwrap();
    assert_eq!(tip, 5_555);
    assert_eq!(pool.healthy_count(), 1);
    assert!(
        pool.take_alerts()
            .iter()
            .any(|a| matches!(a, OperatorAlert::WalletWorkerHung { worker_id: 0, .. }))
    );

    // M2-P1-08: State-changing lock MUST NEVER fail over to another worker after timeout!
    let w1_send_calls = Arc::new(AtomicUsize::new(0));
    struct CountingWallet {
        calls: Arc<AtomicUsize>,
    }
    impl HostWalletCallback for CountingWallet {
        fn get_chain_tip(&self) -> CommonResult<u64> {
            Ok(1)
        }
        fn is_chain_paused(&self) -> CommonResult<bool> {
            Ok(false)
        }
        fn get_receive_address(&self) -> CommonResult<String> {
            Ok("ADDR".into())
        }
        fn estimate_fee(&self, _: u64) -> CommonResult<u64> {
            Ok(1)
        }
        fn send_to_split_address(
            &self,
            _: CommonSplitAddress,
            _: String,
            _: u64,
        ) -> CommonResult<CommonLockReceipt> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(CommonLockReceipt {
                tx_hash: "tx".into(),
                fee: 1,
            })
        }
        fn check_lock_output(&self, _: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
            Ok(CommonLockVerdict::NotFound)
        }
        fn sweep_split_output(&self, _: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(CommonSweepReceipt {
                tx_hashes: vec!["s".into()],
                amount: 1,
                fee: 1,
                remaining_balance: Some(0),
            })
        }
    }
    impl HostWalletTwoPhaseCallback for CountingWallet {
        fn build_split_lock(
            &self,
            _: CommonSplitAddress,
            _: String,
            _: u64,
        ) -> CommonResult<Option<CommonBuiltLock>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(CommonBuiltLock {
                tx_hash: "b".into(),
                tx_metadata: vec![1],
                fee: 1,
            }))
        }
        fn relay_lock(&self, _: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(CommonLockReceipt {
                tx_hash: "r".into(),
                fee: 1,
            })
        }
        fn own_outgoing_to_split(
            &self,
            _: CommonSplitAddress,
            _: String,
        ) -> CommonResult<CommonOwnOutgoing> {
            Ok(CommonOwnOutgoing::NotFound)
        }
        fn sweep_confirmed(&self, _: Vec<String>, _: u32) -> CommonResult<Option<String>> {
            Ok(None)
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
    let counter = Arc::new(CountingWallet {
        calls: Arc::clone(&w1_send_calls),
    });
    let hung2 = Arc::new(HungWallet {
        send_calls: Arc::new(AtomicUsize::new(0)),
    });
    let lock_pool = WalletRpcPool::try_new(
        vec![
            Arc::new(WalletWorker {
                id: 0,
                wallet: hung2.clone(),
                two_phase: Some(hung2),
                healthy: AtomicBool::new(true),
            }),
            Arc::new(WalletWorker {
                id: 1,
                wallet: counter.clone(),
                two_phase: Some(counter),
                healthy: AtomicBool::new(true),
            }),
        ],
        Duration::from_millis(60),
    )
    .unwrap();
    let split = CommonSplitAddress {
        prefix: 18,
        spend_hex: "11".repeat(32),
        view_hex: "22".repeat(32),
        address: "ZEPH_SPLIT_PIN_TEST".into(),
    };
    assert!(
        lock_pool
            .build_split_lock(split.clone(), "ZPH".into(), 1_000)
            .is_err()
    );
    assert_eq!(
        w1_send_calls.load(Ordering::SeqCst),
        0,
        "state-changing build_split_lock MUST NEVER fail over to worker 1 on timeout!"
    );
    assert_eq!(lock_pool.pinned_worker_id(&split.address), Some(0));
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_13_e2e_sol_zph_and_zph_sol_fee_tiers_0_5_50_and_memo_matrix() {
    let _serial = serial_test();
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
                env.clock.target_tip(),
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
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_14_stale_feed_503_quote_tolerance_drift_and_float_rejection() {
    let _serial = serial_test();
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

    // Fresh feed, issue quote, then move feed by 5% (> 25 bps tolerance) -> 503 PRICE_STALE on init
    env.daemon
        .update_reference_feed(5_000_000_000, env.clock.now_utc())
        .unwrap();
    let (body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    env.daemon
        .update_reference_feed(5_500_000_000, env.clock.now_utc())
        .unwrap();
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
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn mk_13b_shielded_opening_create_swap_fund_from_pool_and_settle() {
    let _serial = serial_test();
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
            env.clock.target_tip(),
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

// ---------------------------------------------------------------------------
// R1-B Part B1 Dedicated Regression Suite (`M2-P0-02`, `M2-P1-01..10`, `M2-P2-01..12`)
// ---------------------------------------------------------------------------

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn r1_m2_p1_01_02_boot_recovery_sigusr1_and_admin_uds_isolation() {
    let _serial = serial_test();
    reset_sigusr1_kill_switch();
    let env = setup_env(50, true);
    let data_dir = env._tmp.path().join("maker-data");
    let head_dir = env._tmp.path().join("maker-head");

    // Create & confirm a swap -> sidecar + WAL + head written to disk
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
                session_token: init.session_token.clone(),
                taker_poks: SwapPoksWire {
                    spend_pok_hex: taker_poks.spend_pok_hex,
                    view_pok_hex: taker_poks.view_pok_hex,
                },
            },
            env.clock.now_utc(),
            env.clock.target_tip(),
        )
        .unwrap();
    assert!(
        data_dir
            .join("swaps")
            .join(format!("{}.json", init.swap_id_hex))
            .exists()
    );

    // Simulate clean restart: drop daemon (releasing data_dir + head_dir leases)
    // and construct a brand-new MakerDaemon -> boot recovery MUST automatically
    // resume the persisted swap!
    let mut cfg = MakerConfig::dev_default(
        data_dir.clone(),
        head_dir.clone(),
        env.esc_id.to_base58(),
        50,
    );
    cfg.pow_bits = 4;
    let admin_sock = cfg.effective_admin_socket_path();

    // Nested head_dir inside data_dir MUST be rejected!
    let mut bad_cfg = cfg.clone();
    bad_cfg.head_dir = data_dir.join("nested-head");
    assert!(bad_cfg.validate().is_err());

    // Drop original daemon so single-writer leases release cleanly
    let maker_client = Arc::clone(&env.maker_client);
    let maker_root = env.maker_root.clone();
    let clock = Arc::clone(&env.clock);
    drop(env.daemon);

    let rebooted = Arc::new(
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
    rebooted
        .update_reference_feed(5_000_000_000, clock.now_utc())
        .unwrap();
    assert_eq!(
        rebooted.active_swap_ids(),
        vec![init.swap_id_hex.clone()],
        "boot recovery must automatically load non-terminal swap sidecars"
    );

    // M2-P1-05: Public HTTP MUST NOT expose /admin/kill-switch (404), while
    // dedicated 0600 UDS MakerAdminServer handles /admin/status and /admin/kill-switch!
    let clock_api: Arc<dyn ApiClockAndTip> = clock.clone();
    let mut pub_srv =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&rebooted), Arc::clone(&clock_api))
            .unwrap();
    let mut adm_srv =
        MakerAdminServer::start(&admin_sock, Arc::clone(&rebooted), clock_api).unwrap();
    let sock_mode = std::fs::metadata(&admin_sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600, "admin UDS must have mode 0600");

    let pub_admin_res =
        ureq::post(&format!("{}/admin/kill-switch", pub_srv.base_url())).send_bytes(b"{}");
    assert!(
        matches!(pub_admin_res, Err(ureq::Error::Status(404, _))),
        "public HTTP must return 404 for /admin/kill-switch"
    );
    assert!(!rebooted.is_paused());

    // UDS rejects X-Forwarded-For header
    let mut uds = UnixStream::connect(&admin_sock).unwrap();
    uds.write_all(
        b"POST /admin/kill-switch HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 1.2.3.4\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    let mut resp = String::new();
    uds.read_to_string(&mut resp).unwrap();
    assert!(
        resp.contains("401"),
        "admin UDS must reject proxied headers: {resp}"
    );
    assert!(!rebooted.is_paused());

    // Legitimate UDS call engages kill switch
    let mut uds2 = UnixStream::connect(&admin_sock).unwrap();
    uds2.write_all(
        b"POST /admin/kill-switch HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
    )
    .unwrap();
    let mut resp2 = String::new();
    uds2.read_to_string(&mut resp2).unwrap();
    assert!(resp2.contains("200 OK") && resp2.contains("\"kill_switch\":true"));
    assert!(rebooted.is_paused());

    // Verify SIGUSR1 latch pauses fresh MakerDaemon immediately (`M2-P1-01`)
    pub_srv.stop();
    adm_srv.stop();
    drop(rebooted);
    GLOBAL_SIGUSR1_KILL_SWITCH.store(true, Ordering::SeqCst);
    let env2 = setup_env(50, true);
    assert!(env2.daemon.is_paused());
    let q_err = env2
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
    reset_sigusr1_kill_switch();
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn r1_m2_p1_03_04_confirm_user_wal_rollback_recovered_mode_and_fsync_failure() {
    let _serial = serial_test();
    // 1. WAL rollback -> recovered-party mode keeps swap active and steppable (`M2-P1-04`)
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
                session_token: init.session_token.clone(),
                taker_poks: SwapPoksWire {
                    spend_pok_hex: taker_poks.spend_pok_hex,
                    view_pok_hex: taker_poks.view_pok_hex,
                },
            },
            env.clock.now_utc(),
            env.clock.target_tip(),
        )
        .unwrap();
    let (wal_path, _) = env.daemon.swap_wal_paths(&init.swap_id_hex).unwrap();
    let wal_backup = std::fs::read(&wal_path).unwrap();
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
    let _ = env
        .daemon
        .step_active_swap(
            &init.swap_id_hex,
            env.wallet.clone(),
            Some(env.wallet.clone()),
            env.clock.now_utc(),
        )
        .unwrap();
    // Roll back WAL to older backup while .head has newer tip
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
    assert!(matches!(err, MakerError::WalRollback { .. }));
    assert!(
        env.daemon.is_swap_recovered(&init.swap_id_hex),
        "WAL rollback must recover swap into recovered-party mode in active set"
    );
    // Recovered swap continues stepping cleanly!
    let _step_rec = env
        .daemon
        .step_active_swap(
            &init.swap_id_hex,
            env.wallet.clone(),
            Some(env.wallet.clone()),
            env.clock.now_utc(),
        )
        .unwrap();

    // 2. NEW-1 operator confirm_user resolves NeedsUser halt (`M2-P1-03`)
    let env_u = setup_env(50, true);
    let (body_u, _) = build_solved_init_body(
        &env_u,
        "zph_to_sol",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    let init_u = env_u
        .daemon
        .handle_swap_init(
            &body_u,
            env_u.clock.now_utc(),
            env_u.clock.target_tip(),
            None,
        )
        .unwrap();
    let terms_u = SwapTerms::from_bytes(&hex::decode(&init_u.terms_hex).unwrap()).unwrap();
    let ffi_u = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms_u);
    let poks_u = env_u
        .taker_client
        .prove_swap_keys(CommonRole::Bob, ffi_u)
        .unwrap();
    env_u
        .daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init_u.swap_id_hex.clone(),
                session_token: init_u.session_token,
                taker_poks: SwapPoksWire {
                    spend_pok_hex: poks_u.spend_pok_hex,
                    view_pok_hex: poks_u.view_pok_hex,
                },
            },
            env_u.clock.now_utc(),
            env_u.clock.target_tip(),
        )
        .unwrap();
    let t_near_t2 = terms_u.t2 - 1_500;
    env_u.clock.advance_utc_only(t_near_t2 - START_TS);
    let df_u = parnote_sdk_core::escrow::deployer_fee(terms_u.payout_amount, 50).unwrap();
    env_u.rpc.state.lock().unwrap().accounts.insert(
        terms_u.addresses(&env_u.esc_id).state,
        (
            env_u.esc_id,
            encode_escrow_full_raw(
                &terms_u,
                &env_u.esc_id,
                df_u,
                Status::Ready,
                1,
                START_TS,
                t_near_t2 - 200,
                [0u8; 32],
            ),
        ),
    );
    let step_u = env_u
        .daemon
        .step_active_swap(
            &init_u.swap_id_hex,
            env_u.wallet.clone(),
            Some(env_u.wallet.clone()),
            env_u.clock.now_utc(),
        )
        .unwrap();
    assert!(matches!(step_u.action, CommonSwapAction::NeedsUser { .. }));
    // Operator calls confirm_swap_user -> resolves NeedsUser!
    env_u
        .daemon
        .confirm_swap_user(
            &init_u.swap_id_hex,
            CommonUserConfirmation::RefundFromReadyWithoutFullTimer,
        )
        .unwrap();

    // 3. Fatal WAL/fsync failure during step() engages kill switch + emits FsyncFailure (`M2-P1-04`)
    struct FailingHeadStore {
        fail_writes: AtomicBool,
        store: Mutex<BTreeMap<String, Vec<u8>>>,
    }
    impl HostWalHeadStore for FailingHeadStore {
        fn read_head(&self, swap_id_hex: String) -> CommonResult<Option<Vec<u8>>> {
            Ok(self.store.lock().unwrap().get(&swap_id_hex).cloned())
        }
        fn write_head(&self, swap_id_hex: String, bytes: Vec<u8>) -> CommonResult<()> {
            if self.fail_writes.load(Ordering::SeqCst) {
                return Err(CommonError::Wal {
                    message: "simulated EIO fsync error".into(),
                });
            }
            self.store.lock().unwrap().insert(swap_id_hex, bytes);
            Ok(())
        }
        fn delete_head(&self, swap_id_hex: String) -> CommonResult<()> {
            self.store.lock().unwrap().remove(&swap_id_hex);
            Ok(())
        }
    }
    let fhs = Arc::new(FailingHeadStore {
        fail_writes: AtomicBool::new(false),
        store: Mutex::new(BTreeMap::new()),
    });
    let tmp_f = tempfile::tempdir().unwrap();
    let base_env = setup_env(50, true);
    let mut cfg_f = MakerConfig::dev_default(
        tmp_f.path().join("fd"),
        tmp_f.path().join("fh"),
        base_env.esc_id.to_base58(),
        50,
    );
    cfg_f.pow_bits = 4;
    let d_f = Arc::new(
        MakerDaemon::new(
            cfg_f,
            &base_env.maker_root,
            Arc::clone(&base_env.maker_client),
            "MAKER_ZPH".into(),
            base_env.maker_client.wallet_public_solana_address(),
            Some(fhs.clone()),
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap(),
    );
    d_f.update_reference_feed(5_000_000_000, START_TS).unwrap();
    d_f.update_inventory(50 * LAMPORTS_PER_SOL, 10_000_000_000_000_000);
    let q = d_f
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            START_TS,
        )
        .unwrap();
    let offer = base_env
        .taker_client
        .new_swap_offer(CommonRole::Alice)
        .unwrap();
    let mut b_f = json!({
        "quote_id": q.quote_id,
        "signed_quote": q.signed_quote,
        "direction": "sol_to_zph",
        "asset": "zephyr:ZPH",
        "payout_amount": q.payout_amount,
        "target_amount": q.target_amount,
        "opening": "open_swap_public",
        "taker_auth_pubkey": base_env.taker_client.wallet_swap_auth_address(CommonRole::Alice, 0),
        "taker_offer": {
            "spend_pub_hex": offer.spend_pub_hex,
            "view_pub_hex": offer.view_pub_hex,
            "salt_hex": offer.salt_hex,
        },
        "zeph_height_hint": base_env.clock.target_tip(),
        "include_oracle_memo": true,
        "pow": { "nonce_hex": q.pow_challenge.nonce_hex }
    });
    let rhash: [u8; 32] = Sha256::digest(to_jcs_string(&b_f).unwrap().as_bytes()).into();
    let mk = base_env.maker_root.maker_key().verifying_key().to_bytes();
    let nonce: [u8; 16] = hex::decode(&q.pow_challenge.nonce_hex)
        .unwrap()
        .try_into()
        .unwrap();
    b_f["pow"]["solution_hex"] = json!(hex::encode(solve_pow(
        &mk,
        &nonce,
        &rhash,
        q.pow_challenge.pow_bits
    )));
    let init_f = d_f
        .handle_swap_init(&b_f, START_TS, base_env.clock.target_tip(), None)
        .unwrap();
    let terms_f = SwapTerms::from_bytes(&hex::decode(&init_f.terms_hex).unwrap()).unwrap();
    let poks_f = base_env
        .taker_client
        .prove_swap_keys(
            CommonRole::Alice,
            parnote_ffi_common::types::CommonSwapTerms::from_core(&terms_f),
        )
        .unwrap();
    d_f.handle_swap_confirm(
        SwapConfirmRequest {
            swap_id_hex: init_f.swap_id_hex.clone(),
            session_token: init_f.session_token,
            taker_poks: SwapPoksWire {
                spend_pok_hex: poks_f.spend_pok_hex,
                view_pok_hex: poks_f.view_pok_hex,
            },
        },
        START_TS,
        base_env.clock.target_tip(),
    )
    .unwrap();
    let df_f = parnote_sdk_core::escrow::deployer_fee(terms_f.payout_amount, 50).unwrap();
    base_env.rpc.state.lock().unwrap().accounts.insert(
        terms_f.addresses(&base_env.esc_id).state,
        (
            base_env.esc_id,
            encode_escrow_full_raw(
                &terms_f,
                &base_env.esc_id,
                df_f,
                Status::Open,
                0,
                START_TS,
                0,
                [0u8; 32],
            ),
        ),
    );
    // Inject fsync/WAL write failure on step!
    fhs.fail_writes.store(true, Ordering::SeqCst);
    assert!(
        d_f.step_active_swap(
            &init_f.swap_id_hex,
            base_env.wallet.clone(),
            Some(base_env.wallet.clone()),
            START_TS,
        )
        .is_err()
    );
    assert!(
        d_f.is_paused(),
        "fatal WAL/fsync failure during step() MUST engage kill switch immediately"
    );
    assert!(
        d_f.alerts()
            .iter()
            .any(|a| matches!(a, OperatorAlert::FsyncFailure { .. })),
        "expected CRITICAL FsyncFailure alert"
    );
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn r1_m2_p1_06_gt_12_completed_swaps_capacity_sub60_cap_and_retention_close() {
    let _serial = serial_test();
    // 1. Completing > max_open_swaps (12) swaps removes Done swaps cleanly so #13..#15 succeed!
    let env = setup_env(50, true);
    let mut last_alice_settled_swap = None;
    for i in 0u32..14 {
        let now = env.clock.now_utc();
        env.daemon
            .update_reference_feed(5_000_000_000, now)
            .unwrap();
        let (body, _) = build_solved_init_body(
            &env,
            "zph_to_sol",
            200_000_000, // 0.2 SOL (20 confs < 60, small enough to stay under 15 SOL exposure)
            Some("open_swap_public"),
            true,
            i,
        );
        let init = env
            .daemon
            .handle_swap_init(&body, now, env.clock.target_tip(), None)
            .unwrap();
        let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
        let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
        let poks = env
            .taker_client
            .prove_swap_keys(CommonRole::Bob, ffi_terms)
            .unwrap();
        env.daemon
            .handle_swap_confirm(
                SwapConfirmRequest {
                    swap_id_hex: init.swap_id_hex.clone(),
                    session_token: init.session_token,
                    taker_poks: SwapPoksWire {
                        spend_pok_hex: poks.spend_pok_hex,
                        view_pok_hex: poks.view_pok_hex,
                    },
                },
                now,
                env.clock.target_tip(),
            )
            .unwrap();
        // Put state directly into Settled 220-byte layout (Cancelled + vault_settled=0x02) so step hits Done!
        let addrs = terms.addresses(&env.esc_id);
        let mut settled_raw = vec![0u8; 220];
        settled_raw[0] = 2; // kind = Settled
        settled_raw[1] = 3; // version = 3
        settled_raw[2] = Status::Cancelled as u8;
        settled_raw[3] = 0x02; // vault_settled
        settled_raw[4] = addrs.state_bump;
        settled_raw[5] = addrs.vault_bump;
        settled_raw[8..16].copy_from_slice(&(now + 10).to_le_bytes());
        settled_raw[16..24].copy_from_slice(&terms.zeph_height_hint.to_le_bytes());
        settled_raw[24..56].copy_from_slice(terms.alice_refund_auth.as_bytes());
        settled_raw[56..88].copy_from_slice(terms.bob_claim_auth.as_bytes());
        settled_raw[168..184].copy_from_slice(&terms.asset_chain_tag.0);
        env.rpc
            .state
            .lock()
            .unwrap()
            .accounts
            .insert(addrs.state, (env.esc_id, settled_raw));
        let step = env
            .daemon
            .step_active_swap(
                &init.swap_id_hex,
                env.wallet.clone(),
                Some(env.wallet.clone()),
                now,
            )
            .unwrap();
        assert!(matches!(step.action, CommonSwapAction::Done { .. }));
        assert_eq!(
            env.daemon.active_count(),
            0,
            "Done swap {i} must be removed from active map immediately"
        );
        last_alice_settled_swap = Some(init.swap_id_hex);
        env.clock.advance(5);
    }
    assert!(last_alice_settled_swap.is_some());

    // 2. Due Alice 30-day retention close executes and calls mark_closed!
    let t_after_30d = env.clock.now_utc() + 2_592_100;
    let due_before = env.daemon.due_retention_closes(t_after_30d);
    assert!(!due_before.is_empty());
    let close_results = env
        .daemon
        .execute_due_retention_closes(t_after_30d, Some([0x55; 32]));
    assert!(close_results.iter().all(|r| r.is_ok()));
    assert!(
        env.daemon.due_retention_closes(t_after_30d).is_empty(),
        "due retention closes must be marked closed after execution"
    );

    // 3. Aggregate sub-60-conf reorg exposure cap across pending + active ZphToSol swaps (`M2-P1-06`)
    let env2 = setup_env(50, true);
    env2.daemon
        .update_inventory(100 * LAMPORTS_PER_SOL, 10_000_000_000_000_000);
    // Exposure cap = 15 SOL, max_locked_sol = 10 SOL. Submit two 4.5 SOL pending ZphToSol swaps (= 9 SOL < 10 SOL)
    // and check a third 2 SOL swap hits capacity!
    let mut cfg_cap = MakerConfig::dev_default(
        env2._tmp.path().join("cap-d"),
        env2._tmp.path().join("cap-h"),
        env2.esc_id.to_base58(),
        50,
    );
    cfg_cap.pow_bits = 4;
    cfg_cap.exposure_cap_lamports = 6 * LAMPORTS_PER_SOL;
    cfg_cap.max_locked_sol_lamports = 10 * LAMPORTS_PER_SOL;
    let d_cap = MakerDaemon::new(
        cfg_cap,
        &env2.maker_root,
        Arc::clone(&env2.maker_client),
        "MAKER_ZPH".into(),
        env2.maker_client.wallet_public_solana_address(),
        None,
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    d_cap
        .update_reference_feed(5_000_000_000, START_TS)
        .unwrap();
    d_cap.update_inventory(100 * LAMPORTS_PER_SOL, 10_000_000_000_000_000);

    let make_init = |payout: u64, kidx: u32| {
        let q = d_cap
            .handle_quote("zph_to_sol", "zephyr:ZPH", Some(payout), None, START_TS)
            .unwrap();
        let offer = env2.taker_client.new_swap_offer(CommonRole::Bob).unwrap();
        let mut b = json!({
            "quote_id": q.quote_id,
            "signed_quote": q.signed_quote,
            "direction": "zph_to_sol",
            "asset": "zephyr:ZPH",
            "payout_amount": q.payout_amount,
            "target_amount": q.target_amount,
            "opening": "open_swap_public",
            "taker_auth_pubkey": env2.taker_client.wallet_swap_auth_address(CommonRole::Bob, kidx),
            "taker_offer": {
                "spend_pub_hex": offer.spend_pub_hex,
                "view_pub_hex": offer.view_pub_hex,
                "salt_hex": offer.salt_hex,
            },
            "zeph_height_hint": env2.clock.target_tip(),
            "include_oracle_memo": true,
            "pow": { "nonce_hex": q.pow_challenge.nonce_hex }
        });
        let rh: [u8; 32] = Sha256::digest(to_jcs_string(&b).unwrap().as_bytes()).into();
        let mk = env2.maker_root.maker_key().verifying_key().to_bytes();
        let nonce: [u8; 16] = hex::decode(&q.pow_challenge.nonce_hex)
            .unwrap()
            .try_into()
            .unwrap();
        b["pow"]["solution_hex"] = json!(hex::encode(solve_pow(
            &mk,
            &nonce,
            &rh,
            q.pow_challenge.pow_bits
        )));
        b
    };
    let b1 = make_init(4 * LAMPORTS_PER_SOL, 0); // 4 SOL at 30 confs (< 60)
    d_cap
        .handle_swap_init(&b1, START_TS, env2.clock.target_tip(), None)
        .unwrap();
    let b2 = make_init(3 * LAMPORTS_PER_SOL, 1); // +3 SOL = 7 SOL > 6 SOL sub-60-conf cap!
    let cap_err = d_cap
        .handle_swap_init(&b2, START_TS, env2.clock.target_tip(), None)
        .unwrap_err();
    assert_eq!(cap_err.http_status_and_code().0, 503);
    assert_eq!(cap_err.http_status_and_code().1, "CAPACITY_EXHAUSTED");
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn r1_m2_p1_07_one_sided_quote_rejection_and_feed_sanity() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    // Feed sanity: reject mid == 0 and > 10% single-sample jump (`M2-P2-09`)
    assert!(env.daemon.update_reference_feed(0, START_TS + 1).is_err());
    assert!(
        env.daemon
            .update_reference_feed(6_500_000_000, START_TS + 2)
            .is_err(),
        "30% single-sample jump must be rejected"
    );

    // One-sided quote protection (`M2-P1-07`):
    // Without signed_quote, submitting an adverse price (10 bps worse for maker on sol_to_zph) MUST fail!
    let (mut bad_body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    let orig_target: u64 = bad_body["target_amount"].as_str().unwrap().parse().unwrap();
    let adverse_target = orig_target + (orig_target * 15) / 10_000; // +15 bps more ZPH from maker!
    bad_body.as_object_mut().unwrap().remove("signed_quote");
    bad_body["target_amount"] = json!(adverse_target.to_string());
    // Re-solve PoW for modified body
    bad_body["pow"]
        .as_object_mut()
        .unwrap()
        .remove("solution_hex");
    let rh: [u8; 32] = Sha256::digest(to_jcs_string(&bad_body).unwrap().as_bytes()).into();
    let mk = env.maker_root.maker_key().verifying_key().to_bytes();
    let nonce: [u8; 16] = hex::decode(bad_body["pow"]["nonce_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    bad_body["pow"]["solution_hex"] = json!(hex::encode(solve_pow(&mk, &nonce, &rh, 4)));

    let err = env
        .daemon
        .handle_swap_init(&bad_body, START_TS, env.clock.target_tip(), None)
        .unwrap_err();
    assert_eq!(err.http_status_and_code().0, 503);
    assert_eq!(err.http_status_and_code().1, "PRICE_STALE");

    // Unknown opening string MUST be rejected 400 (`M2-P2-12`)
    let (mut bad_op, _) = build_solved_init_body(
        &env,
        "zph_to_sol",
        LAMPORTS_PER_SOL,
        Some("bogus_opening"),
        true,
        1,
    );
    let _ = &mut bad_op;
    let op_err = env
        .daemon
        .handle_swap_init(&bad_op, START_TS, env.clock.target_tip(), None)
        .unwrap_err();
    assert_eq!(op_err.http_status_and_code().0, 400);
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn r1_m2_p1_10_p2_01_http_oversized_header_cosign_sponsor_pow_flood_and_announcement_seq() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let clock_api: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut server =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), clock_api).unwrap();
    let base = server.base_url();

    // 1. Persisted announcement_seq stays constant on repeated GET /announcement (`M2-P2-06`)
    let a1: Value = ureq::get(&format!("{base}/announcement"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    let a2: Value = ureq::get(&format!("{base}/announcement"))
        .call()
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(a1["sequence"], a2["sequence"]);
    assert_eq!(a1["announcement_hex"], a2["announcement_hex"]);

    // 2. Oversized headers (> 8 KiB) MUST be rejected with 431 (`M2-P1-10`)
    let mut raw_stream = TcpStream::connect(server.addr).unwrap();
    let big_hdr = format!(
        "GET /announcement HTTP/1.1\r\nHost: localhost\r\nX-Pad: {}\r\n\r\n",
        "A".repeat(9 * 1024)
    );
    let _ = raw_stream.write_all(big_hdr.as_bytes());
    let mut raw_buf = [0u8; 512];
    let n = raw_stream.read(&mut raw_buf).unwrap();
    let raw_resp = String::from_utf8_lossy(&raw_buf[..n]);
    assert!(
        raw_resp.starts_with("HTTP/1.1 431"),
        "expected 431 for >8KiB headers, got: {raw_resp}"
    );

    // 3. Stateless HMAC PoW: honest quote survives 10,000 GET /quote floods (`M2-P2-04`)
    let (honest_body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    for _ in 0..10_000 {
        let _ = env.daemon.handle_quote(
            "sol_to_zph",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            START_TS,
        );
    }
    let init: Value = ureq::post(&format!("{base}/swap/init"))
        .send_json(honest_body)
        .unwrap()
        .into_json()
        .unwrap();
    let swap_id_hex = init["swap_id_hex"].as_str().unwrap().to_string();
    let session_token = init["session_token"].as_str().unwrap().to_string();

    // Confirm swap over HTTP
    let terms =
        SwapTerms::from_bytes(&hex::decode(init["terms_hex"].as_str().unwrap()).unwrap()).unwrap();
    let taker_poks = env
        .taker_client
        .prove_swap_keys(
            CommonRole::Alice,
            parnote_ffi_common::types::CommonSwapTerms::from_core(&terms),
        )
        .unwrap();
    let conf_resp: Value = ureq::post(&format!("{base}/swap/confirm"))
        .send_json(json!({
            "swap_id_hex": swap_id_hex,
            "session_token": session_token,
            "taker_poks": {
                "spend_pok_hex": taker_poks.spend_pok_hex,
                "view_pok_hex": taker_poks.view_pok_hex,
            }
        }))
        .unwrap()
        .into_json()
        .unwrap();
    assert_eq!(conf_resp["status"], json!("active"));

    // 4. POST /swap/cosign routed on HTTP: rejects forged auth sig (401), verifies real auth sig
    let addrs = terms.addresses(&env.esc_id);
    let cancel_ix = eix::cancel_mutual(
        &EscrowDeployment::new(env.esc_id, 50, Pubkey([0x33; 32])).unwrap(),
        &terms,
        &addrs,
    );
    let msg = Message::compile_v0(
        &address(&env.taker_root.solana_main_account()),
        &with_budget_explicit_price(&[cancel_ix], 35_000, 100),
        &[],
        [0u8; 32],
    )
    .unwrap();
    let msg_bytes = msg.serialize();
    let bad_cosign = ureq::post(&format!("{base}/swap/cosign")).send_json(json!({
        "swap_id_hex": swap_id_hex,
        "session_token": session_token,
        "kind": "cancel_mutual",
        "message_hex": hex::encode(&msg_bytes),
        "max_fee_lamports": 100_000u64,
        "conflicting_self_spend_confirmations": 20u64,
        "timestamp_secs": START_TS,
        "cosign_seq": 1u64,
        "counterparty_auth_sig_hex": "00".repeat(64),
    }));
    assert!(matches!(bad_cosign, Err(ureq::Error::Status(401, _))));

    // Real counterparty auth signature passes auth gate (and reaches SDK cancel rules)
    let swap_id_arr: [u8; 32] = hex::decode(&swap_id_hex).unwrap().try_into().unwrap();
    let auth_pre = cosign_auth_preimage(&swap_id_arr, &msg_bytes, START_TS, 1);
    let alice_auth_sk = env.taker_root.alice_refund_auth(0);
    let auth_sig = alice_auth_sk.sign(&auth_pre).to_bytes();
    let cosign_res = ureq::post(&format!("{base}/swap/cosign")).send_json(json!({
        "swap_id_hex": swap_id_hex,
        "session_token": session_token,
        "kind": "cancel_mutual",
        "message_hex": hex::encode(&msg_bytes),
        "max_fee_lamports": 100_000u64,
        "conflicting_self_spend_confirmations": 20u64,
        "timestamp_secs": START_TS,
        "cosign_seq": 1u64,
        "counterparty_auth_sig_hex": hex::encode(auth_sig),
    }));
    // Auth passed (NOT 401/404; returns 200 or 400 from SDK state check because swap not Open on chain yet)
    assert!(!matches!(
        cosign_res,
        Err(ureq::Error::Status(401, _)) | Err(ureq::Error::Status(404, _))
    ));

    // 5. POST /swap/sponsor routed on HTTP: valid PoW + session_token -> fails closed 503 SPONSOR_UNAVAILABLE
    let q_sp = env
        .daemon
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            START_TS,
        )
        .unwrap();
    let mut sp_body = json!({
        "swap_id_hex": swap_id_hex,
        "session_token": session_token,
        "create_swap_wire_hex": "00",
        "fund_swap_wire_hex": "00",
        "pow": { "nonce_hex": q_sp.pow_challenge.nonce_hex }
    });
    let sp_rh: [u8; 32] = Sha256::digest(to_jcs_string(&sp_body).unwrap().as_bytes()).into();
    let mk = env.maker_root.maker_key().verifying_key().to_bytes();
    let sp_nonce: [u8; 16] = hex::decode(&q_sp.pow_challenge.nonce_hex)
        .unwrap()
        .try_into()
        .unwrap();
    sp_body["pow"]["solution_hex"] = json!(hex::encode(solve_pow(
        &mk,
        &sp_nonce,
        &sp_rh,
        q_sp.pow_challenge.pow_bits
    )));
    let sp_res = ureq::post(&format!("{base}/swap/sponsor")).send_json(sp_body);
    match sp_res {
        Err(ureq::Error::Status(503, resp)) => {
            let body: Value = resp.into_json().unwrap();
            assert_eq!(body["error"]["code"], json!("SPONSOR_UNAVAILABLE"));
            assert!(body["error"]["correlation_id"].is_string());
        }
        other => panic!("expected 503 SPONSOR_UNAVAILABLE from POST /swap/sponsor, got {other:?}"),
    }

    server.stop();
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn r2_m2_p1_01_wallet_pool_relay_pinning_disjoint_ephemeral_and_zph_fail_closed() {
    let _serial = serial_test();
    reset_sigusr1_kill_switch();

    // 1. MakerConfig validates disjoint ephemeral_wallet_rpc_urls paired 1:1 with wallet_rpc_urls!
    let tmp = tempfile::tempdir().unwrap();
    let esc_b58 = Pubkey([0x22; 32]).to_base58();
    let mut cfg = MakerConfig::dev_default(
        tmp.path().join("data"),
        tmp.path().join("head"),
        esc_b58.clone(),
        50,
    );
    cfg.wallet_rpc_urls = vec!["http://127.0.0.1:18082".into()];
    assert!(
        cfg.validate().is_err(),
        "missing ephemeral_wallet_rpc_urls must fail"
    );
    cfg.ephemeral_wallet_rpc_urls = vec!["http://127.0.0.1:18082".into()];
    assert!(
        cfg.validate().is_err(),
        "overlapping ephemeral URL must fail"
    );
    cfg.ephemeral_wallet_rpc_urls = vec!["http://127.0.0.1:18083".into()];
    assert!(cfg.validate().is_ok());

    // 2. Multi-worker WalletRpcPool: build_split_lock and relay_lock MUST hit the EXACT same worker slot!
    struct RecordingTwoPhaseWorker {
        id: usize,
        log: Arc<Mutex<Vec<(usize, String)>>>,
    }
    impl HostWalletCallback for RecordingTwoPhaseWorker {
        fn get_chain_tip(&self) -> CommonResult<u64> {
            Ok(500_000)
        }
        fn is_chain_paused(&self) -> CommonResult<bool> {
            Ok(false)
        }
        fn get_receive_address(&self) -> CommonResult<String> {
            Ok("ZEPHYRdest".into())
        }
        fn estimate_fee(&self, _: u64) -> CommonResult<u64> {
            Ok(1_000)
        }
        fn send_to_split_address(
            &self,
            _: CommonSplitAddress,
            _: String,
            _: u64,
        ) -> CommonResult<CommonLockReceipt> {
            Ok(CommonLockReceipt {
                tx_hash: "s".into(),
                fee: 1,
            })
        }
        fn check_lock_output(&self, _: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
            Ok(CommonLockVerdict::NotFound)
        }
        fn sweep_split_output(&self, _: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
            Ok(CommonSweepReceipt {
                tx_hashes: vec![],
                amount: 0,
                fee: 0,
                remaining_balance: Some(0),
            })
        }
    }
    impl HostWalletTwoPhaseCallback for RecordingTwoPhaseWorker {
        fn build_split_lock(
            &self,
            split: CommonSplitAddress,
            _asset_type: String,
            _: u64,
        ) -> CommonResult<Option<CommonBuiltLock>> {
            let tx_hash = format!("tx-from-worker-{}-{}", self.id, split.address);
            self.log
                .lock()
                .unwrap()
                .push((self.id, format!("build:{tx_hash}")));
            Ok(Some(CommonBuiltLock {
                tx_hash,
                fee: 500,
                tx_metadata: b"aa".to_vec(),
            }))
        }
        fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
            self.log
                .lock()
                .unwrap()
                .push((self.id, format!("relay:{}", built.tx_hash)));
            Ok(CommonLockReceipt {
                tx_hash: built.tx_hash.clone(),
                fee: built.fee,
            })
        }
        fn own_outgoing_to_split(
            &self,
            _: CommonSplitAddress,
            _: String,
        ) -> CommonResult<CommonOwnOutgoing> {
            Ok(CommonOwnOutgoing::NotFound)
        }
        fn sweep_confirmed(&self, _: Vec<String>, _: u32) -> CommonResult<Option<String>> {
            Ok(None)
        }
        fn incoming_amounts_for_split(
            &self,
            _: CommonSplitAddress,
            _: String,
            _: u64,
        ) -> CommonResult<Vec<u64>> {
            Ok(vec![])
        }
    }

    let log = Arc::new(Mutex::new(Vec::new()));
    let workers: Vec<Arc<WalletWorker>> = (0..3)
        .map(|id| {
            let w = Arc::new(RecordingTwoPhaseWorker {
                id,
                log: Arc::clone(&log),
            });
            Arc::new(WalletWorker {
                id,
                wallet: w.clone(),
                two_phase: Some(w),
                healthy: AtomicBool::new(true),
            })
        })
        .collect();
    let pool = WalletRpcPool::try_new(workers, Duration::from_secs(2)).unwrap();

    for i in 0..6u32 {
        let split_addr = format!("ZEPHYRsplit{i}");
        let split = CommonSplitAddress {
            address: split_addr.clone(),
            spend_hex: "11".repeat(32),
            view_hex: "22".repeat(32),
            prefix: 18,
        };
        let built = pool
            .build_split_lock(split, "ZPH".into(), 10_000)
            .unwrap()
            .unwrap();
        let build_worker = pool.pinned_worker_id(&split_addr).unwrap();
        assert_eq!(
            pool.pinned_worker_id_for_tx(&built.tx_hash),
            Some(build_worker)
        );
        let _ = pool.get_chain_tip().unwrap();
        let _ = pool.get_chain_tip().unwrap();
        let rec = pool.relay_lock(built.clone()).unwrap();
        assert_eq!(rec.tx_hash, built.tx_hash);

        let entries = log.lock().unwrap();
        let build_entry = entries
            .iter()
            .find(|(_, m)| m == &format!("build:{}", built.tx_hash))
            .unwrap();
        let relay_entry = entries
            .iter()
            .find(|(_, m)| m == &format!("relay:{}", built.tx_hash))
            .unwrap();
        assert_eq!(
            build_entry.0, relay_entry.0,
            "relay_lock MUST execute on the EXACT worker slot that built the tx"
        );
        drop(entries);

        pool.unpin_split(&split_addr);
        assert!(pool.pinned_worker_id(&split_addr).is_none());
        assert!(pool.pinned_worker_id_for_tx(&built.tx_hash).is_none());
    }

    // 3. Real ZPH balance fail-closed: fresh daemon rejects SolToZph quotes until update_zph_inventory!
    let env = setup_env(50, true);
    let fresh_tmp = tempfile::tempdir().unwrap();
    let fresh_cfg = MakerConfig::dev_default(
        fresh_tmp.path().join("d"),
        fresh_tmp.path().join("h"),
        env.esc_id.to_base58(),
        50,
    );
    let fresh_daemon = MakerDaemon::new(
        fresh_cfg,
        &env.maker_root,
        Arc::clone(&env.maker_client),
        "ZEPHYRdest".into(),
        address(&env.maker_root.solana_main_account()).to_base58(),
        None,
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    fresh_daemon
        .update_reference_feed(5_000_000_000, START_TS)
        .unwrap();
    fresh_daemon.update_sol_inventory(50 * LAMPORTS_PER_SOL);
    let err = fresh_daemon
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            START_TS,
        )
        .unwrap_err();
    assert_eq!(err.http_status_and_code().1, "CAPACITY_EXHAUSTED");
    fresh_daemon.update_zph_inventory(10_000_000_000_000_000);
    assert!(
        fresh_daemon
            .handle_quote(
                "sol_to_zph",
                "zephyr:ZPH",
                Some(LAMPORTS_PER_SOL),
                None,
                START_TS
            )
            .is_ok()
    );
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn r2_m2_p1_02_sponsor_cosign_pinned_jito_tip_swap_id_and_session_binding() {
    let _serial = serial_test();
    reset_sigusr1_kill_switch();
    let env = setup_env(50, true);
    let pinned_jito_tip_pk = Pubkey([0x7A; 32]);
    let maker_payer = address(&env.maker_root.solana_main_account());
    let maker_fee_rec = maker_payer;
    let pool_prog = Pubkey([0x11; 32]);
    let root_history = Pubkey([0x12; 32]);
    let pool_accounts = PoolAccounts::new(pool_prog, root_history);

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
        .handle_swap_init(&body, START_TS, env.clock.target_tip(), None)
        .unwrap();
    let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
    let addrs = terms.addresses(&env.esc_id);
    let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, 50).unwrap();
    let vault_req = terms.payout_amount + df + terms.claim_stipend;

    let pk = Groth16::<Bn254>::generate_random_parameters_with_reduction(
        SevenPublicTestCircuit {
            publics: [Fr::from(0u64); 7],
        },
        &mut OsRng,
    )
    .unwrap();
    let verifier = Arc::new(ArkGroth16Verifier::from_verifying_key(&pk.vk));
    env.daemon.set_sponsor_verifier(verifier);
    env.daemon
        .set_sponsor_jito_tip_config(Some(pinned_jito_tip_pk), 12_345);

    let ctx = SponsorChainContext {
        pool_program_id: pool_prog,
        root_history,
        frozen_alt_key: None,
        state_rent_lamports: 3_674_880,
        rent_min_0_lamports: 890_880,
        gas_and_tip_lamports: 20_000,
        known_roots: vec![[0x01; 32]],
        spent_nullifiers: vec![],
        recent_blockhashes: vec![[0x44; 32]],
    };
    let ctx_c = ctx.clone();
    env.daemon
        .set_sponsor_context_provider(Arc::new(move || Ok(ctx_c.clone())));

    struct CapturingSubmitter {
        captured: Arc<Mutex<Option<parnote_maker::sponsor::SignedAtomicBundle>>>,
    }
    impl parnote_maker::sponsor::AtomicBundleSubmitter for CapturingSubmitter {
        fn submit_atomic(
            &self,
            tx1: &[u8],
            tx2: &[u8],
            tip: Option<&[u8]>,
        ) -> parnote_maker::error::Result<parnote_maker::sponsor::SponsorSubmission> {
            *self.captured.lock().unwrap() =
                Some((tx1.to_vec(), tx2.to_vec(), tip.map(|t| t.to_vec())));
            Ok(parnote_maker::sponsor::SponsorSubmission {
                mode: parnote_maker::sponsor::AtomicSubmissionMode::JitoBundle {
                    tip_lamports: 12_345,
                },
                bundle_or_tx_id: "captured-bundle-1".into(),
                rent_advanced_lamports: 3_674_880,
            })
        }
    }
    let captured = Arc::new(Mutex::new(None));
    env.daemon
        .set_sponsor_submitter(Arc::new(CapturingSubmitter {
            captured: Arc::clone(&captured),
        }));

    let min_fee =
        ctx.state_rent_lamports + 2 * ctx.rent_min_0_lamports + ctx.gas_and_tip_lamports + 50_000;
    let dep = EscrowDeployment::new(env.esc_id, 50, maker_fee_rec).unwrap();
    let args = TransactArgs {
        proof: [0u8; 128],
        root: [0x01; 32],
        nf_0: [0x02; 32],
        nf_1: [0x03; 32],
        cm_0: [0x04; 32],
        cm_1: [0x05; 32],
        public_in: 0,
        public_out: vault_req,
        fee: min_fee,
        root_index: 0,
        flags: FLAG_BIND_FEE_RECIPIENT | FLAG_HAS_ADAPTER_DATA_HASH,
        ct_0: [0u8; 89],
        ct_1: [0u8; 89],
        adapter_data_hash: Some(addrs.terms_hash),
    };
    let (tx1, tx2, _caller_tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        args,
        false,
        false,
    );

    let mk = env.maker_root.maker_key().verifying_key().to_bytes();
    let solve_sponsor_body = |swap_id: &str, sess_tok: &str, tip_hex: Option<String>| -> Value {
        let q = env
            .daemon
            .handle_quote(
                "sol_to_zph",
                "zephyr:ZPH",
                Some(LAMPORTS_PER_SOL),
                None,
                START_TS,
            )
            .unwrap();
        let mut b = json!({
            "swap_id_hex": swap_id,
            "session_token": sess_tok,
            "create_swap_wire_hex": hex::encode(&tx1),
            "fund_swap_wire_hex": hex::encode(&tx2),
            "pow": { "nonce_hex": q.pow_challenge.nonce_hex }
        });
        if let Some(th) = tip_hex {
            b["tip_tx_wire_hex"] = json!(th);
        }
        let rh: [u8; 32] = Sha256::digest(to_jcs_string(&b).unwrap().as_bytes()).into();
        let nonce: [u8; 16] = hex::decode(&q.pow_challenge.nonce_hex)
            .unwrap()
            .try_into()
            .unwrap();
        b["pow"]["solution_hex"] = json!(hex::encode(solve_pow(
            &mk,
            &nonce,
            &rh,
            q.pow_challenge.pow_bits
        )));
        b
    };

    // 0. Fable S3 M6: Unconfirmed (pending) swap MUST be rejected by /swap/sponsor!
    let unconfirmed_body = solve_sponsor_body(&init.swap_id_hex, &init.session_token, None);
    assert!(
        env.daemon
            .handle_sponsor_http(&unconfirmed_body, START_TS, None)
            .is_err(),
        "Fable S3 M6: unconfirmed pending swap must not be sponsored"
    );

    // Confirm `init` so it becomes an active SolToZph swap eligible for sponsorship.
    let ffi_terms1 = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
    let poks1 = env
        .taker_client
        .prove_swap_keys(CommonRole::Alice, ffi_terms1)
        .unwrap();
    env.daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init.swap_id_hex.clone(),
                session_token: init.session_token.clone(),
                taker_poks: SwapPoksWire {
                    spend_pok_hex: poks1.spend_pok_hex,
                    view_pok_hex: poks1.view_pok_hex,
                },
            },
            START_TS,
            env.clock.target_tip(),
        )
        .unwrap();

    // 1. Unknown swap_id_hex -> REJECTED!
    let bad_swap = solve_sponsor_body(&"ff".repeat(32), &init.session_token, None);
    assert!(
        env.daemon
            .handle_sponsor_http(&bad_swap, START_TS, None)
            .is_err()
    );

    // 2. session_token from another swap -> REJECTED!
    let (body2, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("create_swap"),
        true,
        1,
    );
    let init2 = env
        .daemon
        .handle_swap_init(&body2, START_TS, env.clock.target_tip(), None)
        .unwrap();
    let terms2 = SwapTerms::from_bytes(&hex::decode(&init2.terms_hex).unwrap()).unwrap();
    let poks2 = env
        .taker_client
        .prove_swap_keys(
            CommonRole::Alice,
            parnote_ffi_common::types::CommonSwapTerms::from_core(&terms2),
        )
        .unwrap();
    env.daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init2.swap_id_hex.clone(),
                session_token: init2.session_token.clone(),
                taker_poks: SwapPoksWire {
                    spend_pok_hex: poks2.spend_pok_hex,
                    view_pok_hex: poks2.view_pok_hex,
                },
            },
            START_TS,
            env.clock.target_tip(),
        )
        .unwrap();
    let bad_tok = solve_sponsor_body(&init.swap_id_hex, &init2.session_token, None);
    assert!(
        env.daemon
            .handle_sponsor_http(&bad_tok, START_TS, None)
            .is_err()
    );

    // 3. swap_id_hex belongs to init2 while tx1 belongs to init -> decoded swap_id mismatch REJECTED!
    let mismatched_decoded = solve_sponsor_body(&init2.swap_id_hex, &init2.session_token, None);
    assert!(
        env.daemon
            .handle_sponsor_http(&mismatched_decoded, START_TS, None)
            .is_err()
    );

    // 4. Malicious caller-supplied tip_tx_wire transferring from maker_fee_payer to attacker -> REJECTED!
    let mut attacker_tip_data = Vec::with_capacity(12);
    attacker_tip_data.extend_from_slice(&2u32.to_le_bytes());
    attacker_tip_data.extend_from_slice(&10_000u64.to_le_bytes());
    let attacker_tip_ix = Instruction {
        program_id: parnote_sdk_core::solana::pubkey::well_known::SYSTEM_PROGRAM,
        accounts: vec![
            AccountMeta::writable(maker_payer, true),
            AccountMeta::writable(Pubkey([0xEE; 32]), false),
        ],
        data: attacker_tip_data,
    };
    let bad_tip_tx = Transaction::unsigned(
        Message::compile_v0(&maker_payer, &[attacker_tip_ix], &[], [0x44; 32]).unwrap(),
    )
    .serialize();
    let bad_tip_body = solve_sponsor_body(
        &init.swap_id_hex,
        &init.session_token,
        Some(hex::encode(&bad_tip_tx)),
    );
    assert!(
        env.daemon
            .handle_sponsor_http(&bad_tip_body, START_TS, None)
            .is_err()
    );

    // 4b. R3-M2-P2-01: every intake pause (not only the kill switch) halts sponsorship
    //     with 503 PAUSED, before any verification, co-signing or submission.
    let good_body = solve_sponsor_body(&init.swap_id_hex, &init.session_token, None);
    let expect_paused = |label: &str| {
        let err = env
            .daemon
            .handle_sponsor_http(&good_body, START_TS, None)
            .unwrap_err();
        assert_eq!(
            err.http_status_and_code().0,
            503,
            "POST /swap/sponsor must return 503 while {label}: {err:?}"
        );
        assert_eq!(err.http_status_and_code().1, "PAUSED");
        assert!(
            captured.lock().unwrap().is_none(),
            "nothing may be submitted while {label}"
        );
    };
    env.daemon
        .engage_auto_pause("live SOL balance fell below required open-swap fee reserve");
    let st = env.daemon.status_snapshot(START_TS);
    assert_eq!(st["auto_paused"], json!(true));
    assert_eq!(st["kill_switched"], json!(false));
    expect_paused("auto_paused == true");
    env.daemon.resume_from_admin();
    env.daemon.set_chain_paused(true);
    expect_paused("chain_paused == true");
    env.daemon.set_chain_paused(false);
    env.daemon
        .record_dual_daemon_divergence("tip mismatch > 2 blocks");
    expect_paused("dual_daemon_diverged == true");
    env.daemon.clear_dual_daemon_divergence();
    assert!(!env.daemon.is_paused());

    // 5. Valid POST /swap/sponsor -> co-signs tx1 & tx2 + builds signed internal tip_tx to pinned_jito_tip_pk!
    let sub = env
        .daemon
        .handle_sponsor_http(&good_body, START_TS, None)
        .unwrap();
    assert_eq!(sub.bundle_or_tx_id, "captured-bundle-1");

    let (sub_tx1, sub_tx2, sub_tip_opt) = captured.lock().unwrap().take().unwrap();
    let d1 = Transaction::decode(&sub_tx1).unwrap();
    let d2 = Transaction::decode(&sub_tx2).unwrap();
    let d_tip =
        Transaction::decode(&sub_tip_opt.expect("internal Jito tip_tx must be built")).unwrap();
    assert!(
        parnote_sdk_core::solana::message::verify_strict(
            &maker_payer,
            &d1.message.serialize(),
            &d1.signatures[0]
        ),
        "submitted create_swap tx1 MUST carry valid maker_fee_payer Ed25519 signature"
    );
    assert!(
        parnote_sdk_core::solana::message::verify_strict(
            &maker_payer,
            &d2.message.serialize(),
            &d2.signatures[0]
        ),
        "submitted fund_swap tx2 MUST carry valid maker_fee_payer Ed25519 signature"
    );
    assert!(
        parnote_sdk_core::solana::message::verify_strict(
            &maker_payer,
            &d_tip.message.serialize(),
            &d_tip.signatures[0]
        ),
        "submitted Jito tip_tx MUST carry valid maker_fee_payer Ed25519 signature"
    );
    assert!(
        d_tip.message.static_keys.contains(&pinned_jito_tip_pk),
        "Jito tip_tx MUST pay ONLY the pinned Jito tip pubkey"
    );
}

#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn r2_m2_p2_robustness_cached_tip_cosign_restart_auto_pause_admin_resume_and_corrupt_housekeeping()
{
    let _serial = serial_test();
    reset_sigusr1_kill_switch();

    // 1. R2-M2-P2-01: CachedApiClockTip rejects swap intake (503 PAUSED) when uninitialized/stale!
    let env = setup_env(50, true);
    let cached = Arc::new(parnote_maker::http_api::CachedApiClockTip::new(60));
    assert!(cached.target_tip_checked().is_none());
    let mut http_srv =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), cached.clone()).unwrap();
    let (init_body, _) =
        build_solved_init_body(&env, "sol_to_zph", LAMPORTS_PER_SOL, None, true, 0);
    let stale_res = ureq::post(&format!("{}/swap/init", http_srv.base_url())).send_json(init_body);
    match stale_res {
        Err(ureq::Error::Status(503, resp)) => {
            let v: Value = resp.into_json().unwrap();
            assert_eq!(v["error"]["code"], json!("PAUSED"));
        }
        other => panic!("expected 503 PAUSED when cached tip missing, got {other:?}"),
    }
    http_srv.stop();

    // 2. R2-M2-P2-04: Pinned active session_token survives 4,096+ PowGate flood evictions!
    let mut pg = parnote_maker::pow::PowGate::new([0xAA; 32], 0, 90);
    pg.register_active_session_token("active-swap-token-1", START_TS);
    pg.global_per_min_cap = 10_000;
    for i in 0..4_200u32 {
        let ch = pg.issue_challenge(START_TS + 10, &mut OsRng);
        let nonce: [u8; 16] = hex::decode(&ch.nonce_hex).unwrap().try_into().unwrap();
        let sol = solve_pow(&[0xAA; 32], &nonce, &[i as u8; 32], 0);
        let _ = pg.verify_and_consume(
            &parnote_maker::pow::PowSolution {
                nonce_hex: ch.nonce_hex,
                solution_hex: hex::encode(sol),
            },
            &[i as u8; 32],
            START_TS + 10,
            None,
        );
    }
    pg.prune(START_TS + 7_200);
    assert!(
        pg.check_session_token("active-swap-token-1", START_TS + 7_200)
            .is_ok(),
        "pinned active swap session_token MUST survive 4,096-entry flood eviction"
    );

    // 3. R2-M2-P2-05: POST /admin/resume over 0600 admin UDS clears operator kill switch!
    let admin_sock = env._tmp.path().join("r2_admin.sock");
    let clock_dyn: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut admin_srv =
        MakerAdminServer::start(&admin_sock, Arc::clone(&env.daemon), clock_dyn).unwrap();
    env.daemon.engage_kill_switch("test operator pause");
    assert!(env.daemon.is_paused());
    let mut uds = std::os::unix::net::UnixStream::connect(&admin_sock).unwrap();
    uds.write_all(b"POST /admin/resume HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
        .unwrap();
    let mut resp_str = String::new();
    uds.read_to_string(&mut resp_str).unwrap();
    assert!(
        resp_str.contains("200 OK"),
        "admin resume failed: {resp_str}"
    );
    assert!(
        !env.daemon.is_paused(),
        "POST /admin/resume MUST clear kill switch"
    );
    admin_srv.stop();

    // 4. R2-M2-P2-06: Corrupt retention_schedule.json & sponsor_leases.json quarantined aside without blocking boot!
    let ctmp = tempfile::tempdir().unwrap();
    let data_dir = ctmp.path().join("data");
    let head_dir = ctmp.path().join("head");
    std::fs::create_dir_all(data_dir.join("retention")).unwrap();
    std::fs::create_dir_all(data_dir.join("sponsor")).unwrap();
    std::fs::write(
        data_dir.join("retention/retention_schedule.json"),
        "{corrupt",
    )
    .unwrap();
    std::fs::write(data_dir.join("sponsor/sponsor_leases.json"), "[corrupt").unwrap();

    let ccfg = MakerConfig::dev_default(data_dir.clone(), head_dir, env.esc_id.to_base58(), 50);
    let cdaemon = MakerDaemon::new(
        ccfg,
        &env.maker_root,
        Arc::clone(&env.maker_client),
        "ZEPHYRdest".into(),
        address(&env.maker_root.solana_main_account()).to_base58(),
        None,
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .expect("corrupt housekeeping files MUST NOT block MakerDaemon boot");
    let alerts = cdaemon.alerts();
    let corrupt_alerts = alerts
        .iter()
        .filter(|a| matches!(a, OperatorAlert::HousekeepingCorrupt { .. }))
        .count();
    assert_eq!(
        corrupt_alerts, 2,
        "both corrupt housekeeping files must alert CRITICAL"
    );
    assert!(!data_dir.join("retention/retention_schedule.json").exists());
    assert!(!data_dir.join("sponsor/sponsor_leases.json").exists());
}

// ---------------------------------------------------------------------------
// G3-F16 / G3-F17 regressions (Gate 3 Block 3A live findings)
// ---------------------------------------------------------------------------

/// Seconds one remote `check_lock_output` took live (ephemeral view-wallet restore).
const SLOW_CHECK_SECS: i64 = 25;
/// Solana Devnet blocks produced in `SLOW_CHECK_SECS` (about 4.1 blocks per second live).
const BLOCKS_PER_SLOW_CHECK: u64 = 103;
/// `parnote_sdk_core::swap::rules::LVBH_SLACK_BLOCKS`.
const LVBH_SLACK_BLOCKS: u64 = 64;
// The simulated target latency must exceed the signing slack, or the test proves nothing.
const _: () = assert!(BLOCKS_PER_SLOW_CHECK > LVBH_SLACK_BLOCKS);

/// A target-chain view whose lock check is as slow as a remote `zph-dev` view:
/// every call advances the clock and the Solana cluster while it "waits".
struct SlowTargetWallet {
    inner: Arc<SimTargetWallet>,
    rpc: Arc<SimRpc>,
    clock: Arc<SimClock>,
    slow_checks: AtomicUsize,
}

impl HostWalletCallback for SlowTargetWallet {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.inner.get_chain_tip()
    }
    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.inner.is_chain_paused()
    }
    fn get_receive_address(&self) -> CommonResult<String> {
        self.inner.get_receive_address()
    }
    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        self.inner.estimate_fee(amount)
    }
    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        self.inner.send_to_split_address(split, asset_type, amount)
    }
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        self.clock.advance(SLOW_CHECK_SECS);
        self.rpc.advance_blocks(BLOCKS_PER_SLOW_CHECK);
        self.slow_checks.fetch_add(1, Ordering::SeqCst);
        self.inner.check_lock_output(req)
    }
    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.inner.sweep_split_output(req)
    }
}

impl HostWalletTwoPhaseCallback for SlowTargetWallet {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        self.inner.build_split_lock(split, asset_type, amount)
    }
    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        self.inner.relay_lock(built)
    }
    fn own_outgoing_to_split(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
        self.inner.own_outgoing_to_split(split, asset_type)
    }
    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> CommonResult<Option<String>> {
        self.inner.sweep_confirmed(tx_hashes, min_conf)
    }
    fn incoming_amounts_for_split(
        &self,
        split: CommonSplitAddress,
        tx_hash: String,
        amount: u64,
    ) -> CommonResult<Vec<u64>> {
        self.inner
            .incoming_amounts_for_split(split, tx_hash, amount)
    }
}

/// Negotiates a SOL to ZPH swap (taker Alice) and confirms it with the maker.
fn open_sol_to_zph_taker_session(
    env: &TestEnv,
) -> (
    String,
    parnote_ffi_common::session::CommonSwapSession,
    SwapTerms,
) {
    let (body, _) = build_solved_init_body(
        env,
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
    let sess = env
        .taker_client
        .open_swap_session(
            CommonCreateSwapParams {
                role: CommonRole::Alice,
                terms: ffi_terms,
                key_index: 0,
                opening: Some(CommonOpeningKind::OpenSwapPublic),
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
            env.clock.target_tip(),
        )
        .unwrap();
    (init.swap_id_hex, sess, terms)
}

/// G3-F16: a taker whose target-chain view needs 25 s (103 Devnet blocks) per
/// lock check still signs `open_swap_public` and `set_ready` (non-secret
/// transactions bounded by `lastValidBlockHeight <= height + 150 + 64`), and the
/// swap completes. With the pre-fix order (quorum height read before the slow
/// target observation) every one of those signatures was refused.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn g3_f16_slow_remote_target_view_still_signs_open_and_set_ready() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let slow = Arc::new(SlowTargetWallet {
        inner: Arc::clone(&env.wallet),
        rpc: Arc::clone(&env.rpc),
        clock: Arc::clone(&env.clock),
        slow_checks: AtomicUsize::new(0),
    });
    let (swap_id, taker_sess, terms) = open_sol_to_zph_taker_session(&env);
    let mut taker_signed = Vec::new();
    let mut done = (false, false);
    let mut last = (String::new(), String::new());
    for round in 0..200u64 {
        let s_taker = taker_sess
            .step(slow.clone(), Some(slow.clone()))
            .unwrap_or_else(|e| panic!("taker step {round} failed with a slow target view: {e}"));
        if let (CommonSwapAction::Escrow { kind }, Some(_)) =
            (&s_taker.action, &s_taker.tx_signature_b58)
        {
            taker_signed.push(format!("{kind:?}"));
        }
        let s_maker = env
            .daemon
            .step_active_swap(
                &swap_id,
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
        env.clock.advance(10);
        done = (
            matches!(s_taker.action, CommonSwapAction::Done { .. }),
            matches!(s_maker.action, CommonSwapAction::Done { .. }),
        );
        last = (
            format!("{:?}", s_taker.action),
            format!("{:?}", s_maker.action),
        );
        if done.0 && done.1 {
            break;
        }
    }
    assert!(
        slow.slow_checks.load(Ordering::SeqCst) >= 3,
        "the slow view was exercised"
    );
    assert!(
        taker_signed.iter().any(|k| k.contains("OpenSwapPublic"))
            && taker_signed.iter().any(|k| k.contains("SetReady")),
        "taker signed open_swap_public and set_ready: {taker_signed:?}"
    );
    assert!(
        done.0 && done.1,
        "both parties reach Done, last actions {last:?}"
    );
    // The escrow really moved through set_ready and claim on the simulated chain.
    let recorded = env.rpc.state.lock().unwrap().recorded_txs.clone();
    let kinds: Vec<EscrowIxKind> = recorded
        .iter()
        .filter_map(|w| {
            let dec = decode_transaction(w).ok()?;
            dec.instructions.iter().find_map(|ix| {
                (dec.static_keys[ix.program_id_index as usize] == env.esc_id && !ix.data.is_empty())
                    .then(|| EscrowIxKind::from_disc(ix.data[0]))
                    .flatten()
            })
        })
        .collect();
    assert!(kinds.contains(&EscrowIxKind::OpenSwapPublic), "{kinds:?}");
    assert!(kinds.contains(&EscrowIxKind::SetReady), "{kinds:?}");
    assert!(kinds.contains(&EscrowIxKind::Claim), "{kinds:?}");
    let _ = terms;
}

/// A target wallet whose lock check blocks (a hung remote wallet RPC) until released.
struct BlockingTargetWallet {
    inner: Arc<SimTargetWallet>,
    entered: AtomicBool,
    release: AtomicBool,
}

impl HostWalletCallback for BlockingTargetWallet {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.inner.get_chain_tip()
    }
    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.inner.is_chain_paused()
    }
    fn get_receive_address(&self) -> CommonResult<String> {
        self.inner.get_receive_address()
    }
    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        self.inner.estimate_fee(amount)
    }
    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        self.inner.send_to_split_address(split, asset_type, amount)
    }
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        self.entered.store(true, Ordering::SeqCst);
        while !self.release.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(10));
        }
        self.inner.check_lock_output(req)
    }
    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.inner.sweep_split_output(req)
    }
}

/// G3-F17: while a swap step is blocked inside a hung `check_lock_output`, the
/// independent feed refresher keeps the reference price fresh and
/// `GET /quote/indicative` answers `200` over HTTP for 100 simulated seconds
/// (more than three times `max_feed_age_s`). The negative control (feed only
/// refreshed after the step returns, the pre-fix tick loop) fails closed with
/// `PRICE_STALE` in the same window.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn g3_f17_blocked_swap_step_never_starves_feed_or_indicative_quote() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let (swap_id, _taker_sess, _terms) = open_sol_to_zph_taker_session(&env);
    let blocking = Arc::new(BlockingTargetWallet {
        inner: Arc::clone(&env.wallet),
        entered: AtomicBool::new(false),
        release: AtomicBool::new(false),
    });

    // Block one maker step in check_lock_output (exactly what the live maker hit).
    let step_daemon = Arc::clone(&env.daemon);
    let step_wallet = blocking.clone();
    let step_now = env.clock.now_utc();
    let stepper =
        thread::spawn(move || step_daemon.step_active_swap(&swap_id, step_wallet, None, step_now));
    for _ in 0..500 {
        if blocking.entered.load(Ordering::SeqCst) {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        blocking.entered.load(Ordering::SeqCst),
        "the step is blocked in check_lock_output"
    );

    let clock_api: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut server =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), clock_api).unwrap();
    let url = format!("{}/quote/indicative?asset=zephyr:ZPH", server.base_url());
    let status = |u: &str| match ureq::get(u).call() {
        Ok(r) => (r.status(), String::new()),
        Err(ureq::Error::Status(c, r)) => (c, r.into_string().unwrap_or_default()),
        Err(e) => (0, e.to_string()),
    };

    // Negative control: nothing refreshes the feed while the step is blocked.
    let neg_start = env.clock.now_utc();
    env.clock.advance(40);
    let (code, body) = status(&url);
    assert_eq!(code, 503, "control: stale feed must fail closed");
    assert!(body.contains("PRICE_STALE"), "{body}");

    // Fixed design: the independent refresher (production interval derived from
    // max_feed_age_s; 20 ms here) publishes fresh samples on its own thread.
    assert_eq!(feed_refresh_interval(30), Duration::from_secs(10));
    let stop = Arc::new(AtomicBool::new(false));
    let feed_daemon = Arc::clone(&env.daemon);
    let feed_clock = Arc::clone(&env.clock);
    let refreshes = Arc::new(AtomicUsize::new(0));
    let r = Arc::clone(&refreshes);
    let refresher = spawn_periodic(
        "t-feed",
        Duration::from_millis(20),
        Arc::clone(&stop),
        move || {
            if feed_daemon
                .update_reference_feed(5_000_000_000, feed_clock.now_utc())
                .is_ok()
            {
                r.fetch_add(1, Ordering::SeqCst);
            }
        },
    )
    .unwrap();
    thread::sleep(Duration::from_millis(100));
    for i in 0..20 {
        env.clock.advance(5);
        thread::sleep(Duration::from_millis(60));
        let (code, body) = status(&url);
        assert_eq!(
            code, 200,
            "probe {i}: /quote/indicative must stay 200, got {code} {body}"
        );
        assert!(
            !blocking.release.load(Ordering::SeqCst) && !stepper.is_finished(),
            "the swap step is still blocked"
        );
    }
    assert!(env.clock.now_utc() - neg_start >= 100);
    assert!(
        refreshes.load(Ordering::SeqCst) >= 20,
        "the refresher kept running"
    );

    blocking.release.store(true, Ordering::SeqCst);
    let _ = stepper.join().unwrap();
    stop.store(true, Ordering::SeqCst);
    refresher.join().unwrap();
    server.stop();
}

/// A target view that fails like the live ephemeral `zephyr-wallet-rpc` with a
/// full `--wallet-dir` tmpfs (`G3-F19`) while `fail` is set.
struct FullDirTargetWallet {
    inner: Arc<SimTargetWallet>,
    fail: AtomicBool,
    failed_checks: AtomicUsize,
}

impl HostWalletCallback for FullDirTargetWallet {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.inner.get_chain_tip()
    }
    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.inner.is_chain_paused()
    }
    fn get_receive_address(&self) -> CommonResult<String> {
        self.inner.get_receive_address()
    }
    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        self.inner.estimate_fee(amount)
    }
    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        self.inner.send_to_split_address(split, asset_type, amount)
    }
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        if self.fail.load(Ordering::SeqCst) {
            self.failed_checks.fetch_add(1, Ordering::SeqCst);
            return Err(CommonError::Wallet {
                message: format!(
                    "generate_from_keys: {{\"code\":-1,\"message\":\"Failed to generate wallet: std::exception\"}} viewkey {}",
                    "ab".repeat(32)
                ),
            });
        }
        self.inner.check_lock_output(req)
    }
    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.inner.sweep_split_output(req)
    }
}

impl HostWalletTwoPhaseCallback for FullDirTargetWallet {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        self.inner.build_split_lock(split, asset_type, amount)
    }
    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        self.inner.relay_lock(built)
    }
    fn own_outgoing_to_split(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
        self.inner.own_outgoing_to_split(split, asset_type)
    }
    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> CommonResult<Option<String>> {
        self.inner.sweep_confirmed(tx_hashes, min_conf)
    }
    fn incoming_amounts_for_split(
        &self,
        split: CommonSplitAddress,
        tx_hash: String,
        amount: u64,
    ) -> CommonResult<Vec<u64>> {
        self.inner
            .incoming_amounts_for_split(split, tx_hash, amount)
    }
}

struct G3F19Run {
    t0_offset: i64,
    locked: bool,
    done: (bool, bool),
    escrow_kinds: Vec<EscrowIxKind>,
    step_log: Vec<String>,
    failed_checks: usize,
}

/// A SOL to ZPH swap whose maker target view fails for the first
/// `fail_secs` simulated seconds after the taker opens (the live Drill 6.2
/// condition), then recovers.
fn g3_f19_run(lock_margin_s: i64, fail_secs: i64) -> G3F19Run {
    let env = setup_env_with(50, true, |c| c.maker_bob_lock_margin_s = lock_margin_s);
    let negotiated_at = env.clock.now_utc();
    let (swap_id, taker_sess, terms) = open_sol_to_zph_taker_session(&env);
    let maker_wallet = Arc::new(FullDirTargetWallet {
        inner: Arc::clone(&env.wallet),
        fail: AtomicBool::new(true),
        failed_checks: AtomicUsize::new(0),
    });
    let mut step_log = Vec::new();
    let mut done = (false, false);
    let mut fail_started: Option<i64> = None;
    for round in 0..240u64 {
        let s_taker = taker_sess
            .step(env.wallet.clone(), Some(env.wallet.clone()))
            .unwrap_or_else(|e| panic!("taker step {round}: {e}"));
        if matches!(
            (&s_taker.action, &s_taker.tx_signature_b58),
            (CommonSwapAction::Escrow { .. }, Some(_))
        ) && fail_started.is_none()
        {
            fail_started = Some(env.clock.now_utc());
        }
        if let Some(t) = fail_started
            && env.clock.now_utc() - t >= fail_secs
        {
            maker_wallet.fail.store(false, Ordering::SeqCst);
        }
        let s_maker = env
            .daemon
            .step_active_swap(
                &swap_id,
                maker_wallet.clone(),
                Some(maker_wallet.clone()),
                env.clock.now_utc(),
            )
            .unwrap_or_else(|e| panic!("maker step {round}: {e}"));
        step_log.extend(env.daemon.drain_step_log());
        let split_keys: Vec<String> = env.wallet.locked.lock().unwrap().keys().cloned().collect();
        for sk in split_keys {
            env.wallet.set_confs(&sk, 30);
        }
        // Zephyr Devnet mines about one block per 30 s (measured live).
        env.clock.set_tip(1_000 + (round + 1) / 3);
        env.clock.advance(10);
        done = (
            matches!(s_taker.action, CommonSwapAction::Done { .. }),
            matches!(s_maker.action, CommonSwapAction::Done { .. }),
        );
        if done.0 && done.1 {
            break;
        }
    }
    let recorded = env.rpc.state.lock().unwrap().recorded_txs.clone();
    let escrow_kinds: Vec<EscrowIxKind> = recorded
        .iter()
        .filter_map(|w| {
            let dec = decode_transaction(w).ok()?;
            dec.instructions.iter().find_map(|ix| {
                (dec.static_keys[ix.program_id_index as usize] == env.esc_id && !ix.data.is_empty())
                    .then(|| EscrowIxKind::from_disc(ix.data[0]))
                    .flatten()
            })
        })
        .collect();
    G3F19Run {
        t0_offset: terms.t0 - negotiated_at,
        locked: !env.wallet.locked.lock().unwrap().is_empty(),
        done,
        escrow_kinds,
        step_log,
        failed_checks: maker_wallet.failed_checks.load(Ordering::SeqCst),
    }
}

/// G3-F19: with a target view that fails for 300 s after the open (longer
/// than the old 165 s lock window), the maker logs a structured `wait` line
/// naming the failing `check_lock_output` (without key material), and, with
/// the default 600 s `maker_bob_lock_margin_s`, still locks ZPH once the view
/// recovers; the swap completes on the claim path. The negative control
/// (margin 0, the pre-fix `t0`) never locks and logs the closed lock window.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn g3_f19_failing_target_view_is_logged_and_lock_margin_keeps_maker_locking() {
    let _serial = serial_test();
    let fixed = g3_f19_run(DEFAULT_MAKER_BOB_LOCK_MARGIN_S, 300);
    assert_eq!(
        fixed.t0_offset,
        3_600 + 45 + 120 + 600,
        "t0 carries the lock margin"
    );
    assert!(fixed.failed_checks >= 3, "the failing view was exercised");
    let wait_line = fixed
        .step_log
        .iter()
        .find(|l| l.contains("decision=wait") && l.contains("wallet=error"))
        .unwrap_or_else(|| panic!("no wait line with a wallet error: {:#?}", fixed.step_log));
    assert!(wait_line.starts_with("swap_step swap="), "{wait_line}");
    assert!(wait_line.contains(" role=bob "), "{wait_line}");
    assert!(
        wait_line.contains("wallet_errors=\"check_lock_output: ")
            && wait_line.contains("generate_from_keys"),
        "{wait_line}"
    );
    assert!(
        fixed.step_log.iter().all(|l| !l.contains(&"ab".repeat(32))),
        "no key material in the step log"
    );
    assert!(
        fixed.step_log.iter().any(|l| l.contains("decision=lock")),
        "lock decision logged: {:#?}",
        fixed.step_log
    );
    assert!(
        fixed.locked,
        "the maker locked ZPH after the view recovered"
    );
    assert!(fixed.done.0 && fixed.done.1, "both parties reach Done");
    for k in [
        EscrowIxKind::OpenSwapPublic,
        EscrowIxKind::SetReady,
        EscrowIxKind::Claim,
    ] {
        assert!(
            fixed.escrow_kinds.contains(&k),
            "{k:?} in {:?}",
            fixed.escrow_kinds
        );
    }
    // De-duplication: far fewer lines than maker steps.
    assert!(fixed.step_log.len() < 60, "{} lines", fixed.step_log.len());

    let control = g3_f19_run(0, 300);
    assert_eq!(control.t0_offset, 3_600 + 45 + 120, "pre-fix t0");
    assert!(
        !control.locked,
        "control: the 165 s window closed before the view recovered"
    );
    assert!(
        control
            .step_log
            .iter()
            .any(|l| l.contains("reason=\"lock window closed; waiting for refund or t2\"")),
        "control logs the closed lock window: {:#?}",
        control.step_log
    );
    assert!(!control.escrow_kinds.contains(&EscrowIxKind::Claim));
}

/// W-3: the public API answers CORS preflights and grants the Devnet wallet
/// origin (`dev` default) on `OPTIONS` and `GET /quote/indicative`; other
/// origins get no grant; the admin surface never answers preflights.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn w3_cors_preflight_and_indicative_quote_headers() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let clock_api: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut server =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), clock_api).unwrap();
    let base = server.base_url();
    let call = |method: &str, path: &str, origin: Option<&str>| {
        let mut r = ureq::request(method, &format!("{base}{path}"));
        if let Some(o) = origin {
            r = r
                .set("Origin", o)
                .set("Access-Control-Request-Method", "POST")
                .set("Access-Control-Request-Headers", "content-type");
        }
        match r.call() {
            Ok(resp) => resp,
            Err(ureq::Error::Status(_, resp)) => resp,
            Err(e) => panic!("{method} {path}: {e}"),
        }
    };
    let wallet = "https://wallet-dev.parnote.org";
    let q = "/quote/indicative?asset=zephyr:ZPH";

    let pre = call("OPTIONS", q, Some(wallet));
    assert_eq!(pre.status(), 204);
    assert_eq!(pre.header("Access-Control-Allow-Origin"), Some(wallet));
    assert_eq!(
        pre.header("Access-Control-Allow-Methods"),
        Some("GET, POST, OPTIONS")
    );
    assert_eq!(
        pre.header("Access-Control-Allow-Headers"),
        Some("Content-Type")
    );
    assert_eq!(pre.header("Access-Control-Max-Age"), Some("86400"));
    assert_eq!(pre.header("Vary"), Some("Origin"));
    assert_eq!(pre.header("Access-Control-Allow-Credentials"), None);
    assert_eq!(pre.header("Content-Length"), Some("0"));

    let get = call("GET", q, Some(wallet));
    assert_eq!(get.status(), 200);
    assert_eq!(get.header("Access-Control-Allow-Origin"), Some(wallet));
    assert_eq!(get.header("Vary"), Some("Origin"));
    assert_eq!(get.header("Access-Control-Max-Age"), None);
    let body: Value = get.into_json().unwrap();
    assert!(body.get("bid_e8").is_some() || body.get("mid_e8").is_some() || body.is_object());

    for path in [
        "/announcement",
        "/quote",
        "/swap/init",
        "/swap/confirm",
        "/swap/cosign",
        "/swap/sponsor",
    ] {
        let pre = call("OPTIONS", path, Some(wallet));
        assert_eq!(pre.status(), 204, "{path}");
        assert_eq!(
            pre.header("Access-Control-Allow-Origin"),
            Some(wallet),
            "{path}"
        );
    }
    // A JSON error still carries the grant, so the browser can read it.
    let err = call("POST", "/swap/confirm", Some(wallet));
    assert_eq!(err.status(), 400);
    assert_eq!(err.header("Access-Control-Allow-Origin"), Some(wallet));

    for bad in [
        "https://evil.example",
        "http://wallet-dev.parnote.org",
        "https://wallet-dev.parnote.org.evil.example",
        "null",
    ] {
        let pre = call("OPTIONS", q, Some(bad));
        assert_eq!(pre.status(), 204, "{bad}");
        assert_eq!(pre.header("Access-Control-Allow-Origin"), None, "{bad}");
        assert_eq!(pre.header("Access-Control-Allow-Methods"), None, "{bad}");
        assert_eq!(pre.header("Vary"), Some("Origin"), "{bad}");
        let get = call("GET", q, Some(bad));
        assert_eq!(get.status(), 200, "{bad}");
        assert_eq!(get.header("Access-Control-Allow-Origin"), None, "{bad}");
    }
    let plain = call("GET", q, None);
    assert_eq!(plain.header("Access-Control-Allow-Origin"), None);
    for path in ["/admin/status", "/admin/kill-switch", "/nope"] {
        let pre = call("OPTIONS", path, Some(wallet));
        assert_eq!(pre.status(), 404, "{path}");
        assert_eq!(pre.header("Access-Control-Allow-Origin"), None, "{path}");
    }
    server.stop();
}

/// A worker whose ephemeral lock check takes `check_ms` (a live view-wallet
/// restore and refresh) and whose daemon tip query takes `tip_ms`.
struct SlowEphemeralWallet {
    inner: Arc<SimTargetWallet>,
    check_ms: u64,
    tip_ms: u64,
}

impl HostWalletCallback for SlowEphemeralWallet {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        thread::sleep(Duration::from_millis(self.tip_ms));
        self.inner.get_chain_tip()
    }
    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.inner.is_chain_paused()
    }
    fn get_receive_address(&self) -> CommonResult<String> {
        self.inner.get_receive_address()
    }
    fn estimate_fee(&self, amount: u64) -> CommonResult<u64> {
        self.inner.estimate_fee(amount)
    }
    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        self.inner.send_to_split_address(split, asset_type, amount)
    }
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        thread::sleep(Duration::from_millis(self.check_ms));
        self.inner.check_lock_output(req)
    }
    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.inner.sweep_split_output(req)
    }
}

impl HostWalletTwoPhaseCallback for SlowEphemeralWallet {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        self.inner.build_split_lock(split, asset_type, amount)
    }
    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        self.inner.relay_lock(built)
    }
    fn own_outgoing_to_split(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
        self.inner.own_outgoing_to_split(split, asset_type)
    }
    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> CommonResult<Option<String>> {
        self.inner.sweep_confirmed(tx_hashes, min_conf)
    }
    fn incoming_amounts_for_split(
        &self,
        split: CommonSplitAddress,
        tx_hash: String,
        amount: u64,
    ) -> CommonResult<Vec<u64>> {
        self.inner
            .incoming_amounts_for_split(split, tx_hash, amount)
    }
}

/// G3-F19 (worker bottleneck): a live ephemeral lock check (restore +
/// refresh, 7.7 s to 24.6 s on Devnet) outlasted the 15 s pool timeout, so the
/// pool flagged the only worker hung (`WalletWorkerHung`) and Bob had no target
/// view. Scaled down 100x here: with the ephemeral timeout the slow check
/// succeeds and the worker stays healthy; hot-wallet methods keep the short
/// timeout; the control (one timeout for everything, the pre-fix pool) times
/// out and marks the worker unhealthy.
#[test]
fn g3_f19_slow_ephemeral_lock_check_is_not_a_hung_worker() {
    let _serial = serial_test();
    let clk = Arc::new(SimClock::new(START_TS, 5_555));
    let req = CommonLockCheckRequest {
        split: CommonSplitAddress {
            prefix: 1,
            spend_hex: "aa".repeat(32),
            view_hex: "bb".repeat(32),
            address: "ZEPHYR_SPLIT".into(),
        },
        view_key_hex: "bb".repeat(32),
        asset_type: "ZPH".into(),
        target_amount: 1,
        target_min_conf: 10,
        zeph_height_hint: 5_555,
        bound_tx_hash: None,
        bound_output_key: None,
    };
    let mk_pool = |eph: Option<Duration>| {
        let w = Arc::new(SlowEphemeralWallet {
            inner: Arc::new(SimTargetWallet::new(Arc::clone(&clk))),
            check_ms: 250,
            tip_ms: 250,
        });
        let p = WalletRpcPool::try_new(
            vec![Arc::new(WalletWorker {
                id: 0,
                wallet: w.clone(),
                two_phase: Some(w),
                healthy: AtomicBool::new(true),
            })],
            Duration::from_millis(80),
        )
        .unwrap();
        match eph {
            Some(d) => p.with_ephemeral_call_timeout(d),
            None => p,
        }
    };

    let fixed = mk_pool(Some(Duration::from_secs(2)));
    assert_eq!(
        fixed.timeout_for("check_lock_output"),
        Duration::from_secs(2)
    );
    assert_eq!(
        fixed.timeout_for("sweep_split_output"),
        Duration::from_secs(2)
    );
    assert_eq!(
        fixed.timeout_for("get_chain_tip"),
        Duration::from_millis(80)
    );
    assert_eq!(
        fixed.timeout_for("send_to_split_address"),
        Duration::from_millis(80)
    );
    for i in 0..3 {
        let v = fixed
            .check_lock_output(req.clone())
            .unwrap_or_else(|e| panic!("slow ephemeral check {i}: {e}"));
        assert!(matches!(v, CommonLockVerdict::NotFound), "{v:?}");
    }
    assert!(
        fixed.take_alerts().is_empty(),
        "no WalletWorkerHung for a slow but live check"
    );
    // Hot-wallet / daemon calls keep the short timeout and still detect hangs.
    assert!(fixed.get_chain_tip().is_err());
    assert!(fixed.take_alerts().iter().any(
        |a| matches!(a, OperatorAlert::WalletWorkerHung { method, .. } if method == "get_chain_tip")
    ));

    let control = mk_pool(None);
    let e = control
        .check_lock_output(req.clone())
        .expect_err("pre-fix pool times out");
    assert!(
        e.to_string().contains("timed out on check_lock_output"),
        "{e}"
    );
    assert!(
        control
            .take_alerts()
            .iter()
            .any(|a| matches!(a, OperatorAlert::WalletWorkerHung { method, .. } if method == "check_lock_output"))
    );
    // A shorter ephemeral timeout is never below the general one.
    let floor = mk_pool(Some(Duration::from_millis(1)));
    assert_eq!(
        floor.timeout_for("check_lock_output"),
        Duration::from_millis(80)
    );
}

/// Reads `GET /quote/indicative?asset=zephyr:ZPH` over HTTP (`W-20` tests).
fn w20_indicative(base: &str) -> (u16, Value) {
    let url = format!("{base}/quote/indicative?asset=zephyr:ZPH");
    match ureq::get(&url).call() {
        Ok(r) => (r.status(), r.into_json().unwrap_or(Value::Null)),
        Err(ureq::Error::Status(c, r)) => (c, Value::String(r.into_string().unwrap_or_default())),
        Err(e) => (0, Value::String(e.to_string())),
    }
}

fn w20_bid_ask(v: &Value) -> (u64, u64) {
    (
        v["payload"]["bid_e8"].as_str().unwrap().parse().unwrap(),
        v["payload"]["ask_e8"].as_str().unwrap().parse().unwrap(),
    )
}

fn w20_assert_rejected(env: &TestEnv, mid: u64, what: &str) {
    let err = env
        .daemon
        .update_reference_feed(mid, env.clock.now_utc())
        .expect_err(what);
    assert_eq!(err.http_status_and_code().1, "PRICE_STALE", "{what}");
}

/// `W-20` Test 1: a single-sample (and a two-sample) +15% spike is still
/// rejected, the normal price stays active, and a spike interrupted by a normal
/// sample never accumulates toward a regime-shift confirmation.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn w20_single_sample_spike_rejected_normal_price_stays_active() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let clock_api: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut server =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), clock_api).unwrap();
    let base = server.base_url();
    let (code, v) = w20_indicative(&base);
    assert_eq!(code, 200, "{v}");
    let baseline = w20_bid_ask(&v);
    let normal = 5_000_000_000u64; // 50 ZPH/SOL (setup_env baseline)
    let spike = 5_750_000_000u64; // +15%

    // One-sample spike, then the normal price.
    env.clock.advance(10);
    w20_assert_rejected(&env, spike, "single +15% spike must be rejected");
    env.clock.advance(10);
    assert_eq!(
        env.daemon
            .update_reference_feed(normal, env.clock.now_utc())
            .unwrap(),
        FeedUpdate::Accepted
    );
    let (code, v) = w20_indicative(&base);
    assert_eq!(code, 200, "{v}");
    assert_eq!(w20_bid_ask(&v), baseline, "normal price stays active");

    // Two-sample spike, then the normal price: still rejected, never confirmed.
    for i in 0..2 {
        env.clock.advance(10);
        w20_assert_rejected(&env, spike, &format!("two-sample spike sample {i}"));
    }
    env.clock.advance(10);
    assert_eq!(
        env.daemon
            .update_reference_feed(normal, env.clock.now_utc())
            .unwrap(),
        FeedUpdate::Accepted
    );
    // The normal sample cleared the candidate: two more spikes stay rejected.
    for i in 0..2 {
        env.clock.advance(10);
        w20_assert_rejected(&env, spike, &format!("post-reset spike sample {i}"));
    }
    let (code, v) = w20_indicative(&base);
    assert_eq!(code, 200, "{v}");
    assert_eq!(w20_bid_ask(&v), baseline, "spike never became the price");
    server.stop();
}

/// `W-20` Test 2: an oscillating noisy feed (+15% / +35% / +15% ...) and a
/// feed that wanders more than 200 bps between over-cap samples never confirm.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn w20_oscillating_noisy_feed_never_confirms() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    for (i, mid) in [
        5_750_000_000u64, // +15%
        6_750_000_000,    // +35%
        5_750_000_000,
        6_750_000_000,
        5_750_000_000,
        6_750_000_000,
        5_750_000_000,
        6_750_000_000,
        5_750_000_000,
    ]
    .into_iter()
    .enumerate()
    {
        env.clock.advance(10);
        w20_assert_rejected(&env, mid, &format!("oscillating sample {i}"));
    }
    // Steady 300 bps steps (each beyond the 200 bps consistency band of the
    // pending candidate) also never confirm.
    for (i, mid) in [
        5_750_000_000u64,
        5_922_500_000, // +300 bps of 5.75e9
        6_100_175_000, // +300 bps again
        5_750_000_000,
        6_100_175_000,
    ]
    .into_iter()
    .enumerate()
    {
        env.clock.advance(10);
        w20_assert_rejected(&env, mid, &format!("wandering sample {i}"));
    }
    // The last accepted price is still the baseline: the baseline price is
    // accepted as an ordinary in-cap sample (a confirmed +15% or +35% price
    // would have rejected it as a > 10% jump).
    env.clock.advance(10);
    assert_eq!(
        env.daemon
            .update_reference_feed(5_000_000_000, env.clock.now_utc())
            .unwrap(),
        FeedUpdate::Accepted
    );
}

/// `W-20` Test 3: a genuine +12% move sustained for 3 consecutive consistent
/// samples (within 200 bps) is confirmed on the third sample, and
/// `/quote/indicative` answers `200` at the new market level (never latched in
/// `503 PRICE_STALE`).
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn w20_sustained_regime_shift_confirms_after_three_samples() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let clock_api: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut server =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), clock_api).unwrap();
    let base = server.base_url();
    let (code, v) = w20_indicative(&base);
    assert_eq!(code, 200, "{v}");
    let (old_bid, old_ask) = w20_bid_ask(&v);

    // Samples 1 and 2 (+12%, +13%, both within 200 bps of the candidate) are rejected.
    env.clock.advance(10);
    w20_assert_rejected(&env, 5_600_000_000, "sample 1 rejected");
    env.clock.advance(10);
    w20_assert_rejected(&env, 5_650_000_000, "sample 2 rejected");
    // Sample 3 (within 200 bps of the 5.6e9 candidate) confirms the shift.
    env.clock.advance(10);
    let confirmed = env
        .daemon
        .update_reference_feed(5_610_000_000, env.clock.now_utc())
        .unwrap();
    assert_eq!(
        confirmed,
        FeedUpdate::RegimeShiftConfirmed {
            from_e8: 5_000_000_000,
            to_e8: 5_610_000_000,
            samples: FEED_REGIME_CONFIRM_SAMPLES,
            first_seen_utc: START_TS + 10,
        }
    );
    let (code, v) = w20_indicative(&base);
    assert_eq!(code, 200, "{v}");
    let (bid, ask) = w20_bid_ask(&v);
    assert!(
        bid > old_bid && ask > old_ask,
        "quote moved to the new level"
    );
    assert!(
        bid > 5_400_000_000 && bid <= 5_610_000_000 && ask >= 5_610_000_000,
        "bid {bid} ask {ask} bracket the new 56.1 ZPH/SOL mid"
    );

    // The maker keeps quoting at the new level well past max_feed_age_s.
    for i in 0..10 {
        env.clock.advance(10);
        assert_eq!(
            env.daemon
                .update_reference_feed(5_605_000_000, env.clock.now_utc())
                .unwrap(),
            FeedUpdate::Accepted,
            "sample {i} at the new level"
        );
        let (code, v) = w20_indicative(&base);
        assert_eq!(code, 200, "probe {i}: {v}");
    }
    server.stop();
}

// ---------------------------------------------------------------------------
// Phase 3.5b: multi-asset Zephyr swaps (ZPH, ZSD, ZRS, ZYS)
// ---------------------------------------------------------------------------

const P35B_ASSETS: [(&str, &str, u64); 4] = [
    // (asset_chain_tag, wire asset, mid_price_e8 = whole units per SOL, scaled by 1e8)
    ("zephyr:ZPH", "ZPH", 5_000_000_000),
    ("zephyr:ZSD", "ZSD", 13_000_000_000),
    ("zephyr:ZRS", "ZRS", 200_000_000_000),
    ("zephyr:ZYS", "ZYS", 6_000_000_000),
];

fn p35b_assets_cfg(tags: &[&str]) -> Vec<AssetConfig> {
    tags.iter()
        .map(|t| AssetConfig {
            chain_tag: (*t).into(),
            reference_feed_url: None,
            hot_floor_atomic: Some(1_000_000_000_000),
            min_reference_price_e8: None,
            max_reference_price_e8: None,
        })
        .collect()
}

/// A maker serving all four Zephyr assets, each with its own fresh feed and
/// a large observed unlocked balance.
fn p35b_env(tweak: impl FnOnce(&mut MakerConfig)) -> TestEnv {
    let env = setup_env_with(50, true, |c| {
        c.assets = p35b_assets_cfg(&["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]);
        tweak(c);
    });
    let now = env.clock.now_utc();
    for (tag, _, mid) in P35B_ASSETS {
        if env.daemon.served_assets().iter().any(|a| a == tag) {
            env.daemon
                .update_asset_reference_feed(tag, mid, now)
                .unwrap();
            env.daemon
                .update_target_inventory(tag, 10_000_000_000_000_000);
        }
    }
    env
}

fn p35b_init_body(
    env: &TestEnv,
    asset: &str,
    direction: &str,
    payout: u64,
    taker_key_index: u32,
) -> (Value, parnote_maker::engine::QuoteResponse) {
    p35b_init_body_hint(
        env,
        asset,
        direction,
        payout,
        taker_key_index,
        env.clock.target_tip(),
    )
}

fn p35b_init_body_hint(
    env: &TestEnv,
    asset: &str,
    direction: &str,
    payout: u64,
    taker_key_index: u32,
    hint: u64,
) -> (Value, parnote_maker::engine::QuoteResponse) {
    let now = env.clock.now_utc();
    let q = env
        .daemon
        .handle_quote(direction, asset, Some(payout), None, now)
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
        "signed_quote": q.signed_quote,
        "direction": direction,
        "asset": asset,
        "payout_amount": q.payout_amount,
        "target_amount": q.target_amount,
        "opening": "open_swap_public",
        "taker_auth_pubkey": taker_auth,
        "taker_offer": {
            "spend_pub_hex": offer.spend_pub_hex,
            "view_pub_hex": offer.view_pub_hex,
            "salt_hex": offer.salt_hex,
        },
        "zeph_height_hint": hint,
        "include_oracle_memo": true,
        "pow": { "nonce_hex": q.pow_challenge.nonce_hex },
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
    (body, q)
}

/// One simulated Zephyr chain whose outputs carry an asset type.
#[derive(Default)]
struct AssetChain {
    /// split address -> (tx_hash, amount, confirmations, wire asset)
    locked: Mutex<BTreeMap<String, (String, u64, u64, String)>>,
    lock_calls: AtomicUsize,
}

enum AssetMode {
    /// A user wallet for one asset (the taker).
    Fixed(String),
    /// The maker's routing: the asset the engine bound to the split.
    Registry(Arc<SplitAssetRegistry>),
}

/// Asset-aware simulated wallet: locks record their asset, and a lock check
/// confirms only an output whose asset equals the request's `asset_type`.
struct AssetSimWallet {
    clock: Arc<SimClock>,
    chain: Arc<AssetChain>,
    mode: AssetMode,
    /// `(method, asset)` of every call that names an asset.
    seen: Mutex<Vec<(String, String)>>,
}

impl AssetSimWallet {
    fn send_asset(&self, split: &str) -> CommonResult<String> {
        match &self.mode {
            AssetMode::Fixed(a) => Ok(a.clone()),
            AssetMode::Registry(r) => r.get(split).ok_or_else(|| CommonError::Wallet {
                message: "no asset bound to split".into(),
            }),
        }
    }
    fn assets_seen(&self, method: &str) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == method)
            .map(|(_, a)| a.clone())
            .collect()
    }
}

impl HostWalletCallback for AssetSimWallet {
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
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        let asset = self.send_asset(&split.address)?;
        if matches!(self.mode, AssetMode::Registry(_)) {
            // A `Fixed` wallet deliberately locks a wrong asset (`Neg-2`).
            assert_eq!(
                asset_type, asset,
                "P1-02: the SDK names the swap's wire asset"
            );
        }
        self.seen
            .lock()
            .unwrap()
            .push(("send".into(), asset.clone()));
        let n = self.chain.lock_calls.fetch_add(1, Ordering::SeqCst);
        let h = format!("{:064x}", 0x3000 + n);
        self.chain
            .locked
            .lock()
            .unwrap()
            .insert(split.address, (h.clone(), amount, 0, asset));
        Ok(CommonLockReceipt {
            tx_hash: h,
            fee: 500_000_000,
        })
    }
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        self.seen
            .lock()
            .unwrap()
            .push(("check".into(), req.asset_type.clone()));
        match self
            .chain
            .locked
            .lock()
            .unwrap()
            .get(&req.split.address)
            .cloned()
        {
            Some((_, _, _, asset)) if asset != req.asset_type => Ok(CommonLockVerdict::Rejected {
                reasons: vec![format!(
                    "wire asset_type is not exactly {:?}",
                    req.asset_type
                )],
            }),
            Some((h, amt, confs, _)) if confs >= req.target_min_conf as u64 => {
                Ok(CommonLockVerdict::Confirmed {
                    tx_hash: h,
                    output_key: "cc".repeat(32),
                    amount: amt,
                })
            }
            Some((h, _, confs, _)) => Ok(CommonLockVerdict::Pending {
                tx_hash: h,
                confirmations: confs,
            }),
            None => Ok(CommonLockVerdict::NotFound),
        }
    }
    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.seen
            .lock()
            .unwrap()
            .push(("sweep".into(), req.asset_type.clone()));
        Ok(CommonSweepReceipt {
            tx_hashes: vec!["ee".repeat(32)],
            amount: 1_000_000_000_000,
            fee: 500_000_000,
            remaining_balance: Some(0),
        })
    }
}

impl HostWalletTwoPhaseCallback for AssetSimWallet {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        let asset = self.send_asset(&split.address)?;
        if matches!(self.mode, AssetMode::Registry(_)) {
            // A `Fixed` wallet deliberately locks a wrong asset (`Neg-2`).
            assert_eq!(
                asset_type, asset,
                "P1-02: the SDK names the swap's wire asset"
            );
        }
        self.seen
            .lock()
            .unwrap()
            .push(("build".into(), asset.clone()));
        let n = self.chain.lock_calls.fetch_add(1, Ordering::SeqCst);
        let h = format!("{:064x}", 0x4000 + n);
        let meta = format!("meta:{}:{amount}:{asset}", split.address).into_bytes();
        Ok(Some(CommonBuiltLock {
            tx_hash: h,
            tx_metadata: meta,
            fee: 500_000_000,
        }))
    }
    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        let s = String::from_utf8(built.tx_metadata.clone()).unwrap();
        let parts: Vec<&str> = s.split(':').collect();
        let (addr, amt, asset) = (parts[1].to_string(), parts[2].parse().unwrap(), parts[3]);
        self.chain.locked.lock().unwrap().entry(addr).or_insert((
            built.tx_hash.clone(),
            amt,
            0,
            asset.to_string(),
        ));
        Ok(CommonLockReceipt {
            tx_hash: built.tx_hash.clone(),
            fee: built.fee,
        })
    }
    fn own_outgoing_to_split(
        &self,
        split: CommonSplitAddress,
        _asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
        match self.chain.locked.lock().unwrap().get(&split.address) {
            Some((h, _, _, _)) => Ok(CommonOwnOutgoing::Found { tx_hash: h.clone() }),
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

/// Full lifecycle of one swap per asset and direction against a maker that
/// serves all four assets: the terms carry the asset, the memo carries its
/// token, the maker's lock is built in exactly that asset (the split binding
/// routes it), and every lock check by both parties names that asset.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_e2e_each_zephyr_asset_both_directions() {
    let _serial = serial_test();
    for (tag, wire, _) in P35B_ASSETS {
        for dir in ["sol_to_zph", "zph_to_sol"] {
            let env = p35b_env(|_| {});
            let (body, q) = p35b_init_body(&env, tag, dir, LAMPORTS_PER_SOL, 0);
            assert_eq!(q.asset, tag);
            assert_eq!(q.signed_quote.asset, tag);
            assert_eq!(q.asset_status, "OK");
            let init = env
                .daemon
                .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
                .unwrap();
            let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
            assert_eq!(terms.asset_chain_tag.as_str(), tag, "{tag} {dir}");
            let memo = init.oracle_memo.clone().expect("both sides opt in");
            assert!(memo.starts_with(&format!("PNQ1:{wire}:")), "{memo}");

            let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
            let taker_role = if dir == "sol_to_zph" {
                CommonRole::Alice
            } else {
                CommonRole::Bob
            };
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
                    CommonT0Profile::Standard,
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
                        t0_profile: CommonT0Profile::Standard,
                        target_destination: "TAKER_ZEPHYR".into(),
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
                    env.clock.target_tip(),
                )
                .unwrap();

            let chain = Arc::new(AssetChain::default());
            let taker_wallet = Arc::new(AssetSimWallet {
                clock: Arc::clone(&env.clock),
                chain: Arc::clone(&chain),
                mode: AssetMode::Fixed(wire.into()),
                seen: Mutex::new(Vec::new()),
            });
            let maker_wallet = Arc::new(AssetSimWallet {
                clock: Arc::clone(&env.clock),
                chain: Arc::clone(&chain),
                mode: AssetMode::Registry(env.daemon.split_asset_registry()),
                seen: Mutex::new(Vec::new()),
            });
            let mut done = false;
            // 48 rounds of 60 s cover the 5..30 min random sweep jitter.
            for round in 0..48 {
                let s_taker = taker_sess
                    .step(taker_wallet.clone(), Some(taker_wallet.clone()))
                    .unwrap();
                let s_maker = env
                    .daemon
                    .step_active_swap(
                        &init.swap_id_hex,
                        maker_wallet.clone(),
                        Some(maker_wallet.clone()),
                        env.clock.now_utc(),
                    )
                    .unwrap();
                let keys: Vec<String> = chain.locked.lock().unwrap().keys().cloned().collect();
                for k in keys {
                    if let Some(e) = chain.locked.lock().unwrap().get_mut(&k) {
                        e.2 = 30;
                    }
                }
                if std::env::var("P35B_DEBUG").is_ok() {
                    eprintln!(
                        "{tag} {dir} round {round}: taker {:?} maker {:?}",
                        s_taker.action, s_maker.action
                    );
                    for l in env.daemon.drain_step_log() {
                        eprintln!("  {l}");
                    }
                }
                env.clock.set_tip(1_000 + (round + 1) * 5);
                env.clock.advance(60);
                if matches!(s_taker.action, CommonSwapAction::Done { .. })
                    && matches!(s_maker.action, CommonSwapAction::Done { .. })
                {
                    done = true;
                    break;
                }
            }
            assert!(done, "{tag} {dir} must complete");
            let locks: Vec<String> = chain
                .locked
                .lock()
                .unwrap()
                .values()
                .map(|v| v.3.clone())
                .collect();
            assert_eq!(
                locks,
                vec![wire.to_string()],
                "{tag} {dir}: exactly one lock, in {wire}"
            );
            let (locker, watcher) = if dir == "sol_to_zph" {
                (&maker_wallet, &taker_wallet)
            } else {
                (&taker_wallet, &maker_wallet)
            };
            let sends: Vec<String> =
                [locker.assets_seen("build"), locker.assets_seen("send")].concat();
            assert!(
                !sends.is_empty() && sends.iter().all(|a| a == wire),
                "{tag} {dir}: {sends:?}"
            );
            for w in [&maker_wallet, &taker_wallet] {
                let checks = w.assets_seen("check");
                assert!(checks.iter().all(|a| a == wire), "{tag} {dir}: {checks:?}");
            }
            assert!(
                !watcher.assets_seen("check").is_empty(),
                "{tag} {dir}: the receiver checked the lock"
            );
            // The binding is dropped once the swap leaves `active`.
            assert!(env.daemon.split_asset_registry().is_empty(), "{tag} {dir}");
        }
    }
}

/// A lock in another asset at the swap's split address is never accepted by
/// the receiving maker: the swap does not reach `set_ready` (`Neg-2`, all 12
/// cross-asset pairs, maker as SOL-side Alice).
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_neg2_maker_never_accepts_cross_asset_lock() {
    let _serial = serial_test();
    let mut pairs = 0;
    for (tag, wire, _) in P35B_ASSETS {
        for (_, other, _) in P35B_ASSETS.iter().filter(|(_, w, _)| *w != wire) {
            let env = p35b_env(|_| {});
            let (body, _) = p35b_init_body(&env, tag, "zph_to_sol", LAMPORTS_PER_SOL, 0);
            let init = env
                .daemon
                .handle_swap_init(&body, env.clock.now_utc(), env.clock.target_tip(), None)
                .unwrap();
            let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
            let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
            let maker_poks = parnote_ffi_common::types::CommonPartyPoks {
                spend_pok_hex: init.maker_poks.spend_pok_hex.clone(),
                view_pok_hex: init.maker_poks.view_pok_hex.clone(),
            };
            let tok = env
                .taker_client
                .check_agreed_terms(
                    CommonRole::Bob,
                    ffi_terms.clone(),
                    maker_poks,
                    CommonT0Profile::Standard,
                    env.clock.target_tip(),
                )
                .unwrap();
            let taker_poks = env
                .taker_client
                .prove_swap_keys(CommonRole::Bob, ffi_terms.clone())
                .unwrap();
            let taker_sess = env
                .taker_client
                .open_swap_session(
                    CommonCreateSwapParams {
                        role: CommonRole::Bob,
                        terms: ffi_terms,
                        key_index: 0,
                        opening: None,
                        t0_profile: CommonT0Profile::Standard,
                        target_destination: "TAKER_ZEPHYR".into(),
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
                    env.clock.target_tip(),
                )
                .unwrap();
            let chain = Arc::new(AssetChain::default());
            // The taker (Bob) locks in the WRONG asset at the right split address.
            let taker_wallet = Arc::new(AssetSimWallet {
                clock: Arc::clone(&env.clock),
                chain: Arc::clone(&chain),
                mode: AssetMode::Fixed((*other).into()),
                seen: Mutex::new(Vec::new()),
            });
            let maker_wallet = Arc::new(AssetSimWallet {
                clock: Arc::clone(&env.clock),
                chain: Arc::clone(&chain),
                mode: AssetMode::Registry(env.daemon.split_asset_registry()),
                seen: Mutex::new(Vec::new()),
            });
            for round in 0..12 {
                let _ = taker_sess.step(taker_wallet.clone(), Some(taker_wallet.clone()));
                let _ = env.daemon.step_active_swap(
                    &init.swap_id_hex,
                    maker_wallet.clone(),
                    Some(maker_wallet.clone()),
                    env.clock.now_utc(),
                );
                let keys: Vec<String> = chain.locked.lock().unwrap().keys().cloned().collect();
                for k in keys {
                    if let Some(e) = chain.locked.lock().unwrap().get_mut(&k) {
                        e.2 = 30;
                    }
                }
                env.clock.set_tip(1_000 + (round + 1) * 5);
                env.clock.advance(60);
            }
            assert!(
                chain.locked.lock().unwrap().values().any(|v| v.3 == *other),
                "{tag}: the {other} lock landed"
            );
            let checks = maker_wallet.assets_seen("check");
            assert!(
                !checks.is_empty() && checks.iter().all(|a| a == wire),
                "{tag}: {checks:?}"
            );
            // The maker (Alice) never sent set_ready over a cross-asset lock.
            let recorded = env.rpc.state.lock().unwrap().recorded_txs.clone();
            for wire_tx in &recorded {
                let dec = decode_transaction(wire_tx).unwrap();
                for ix in &dec.instructions {
                    if dec.static_keys[ix.program_id_index as usize] == env.esc_id
                        && !ix.data.is_empty()
                    {
                        assert_ne!(
                            EscrowIxKind::from_disc(ix.data[0]),
                            Some(EscrowIxKind::SetReady),
                            "{tag} <- {other}: set_ready over a cross-asset lock"
                        );
                    }
                }
            }
            pairs += 1;
        }
    }
    assert_eq!(pairs, 12);
}

/// Indicative quotes per asset: each payload echoes its asset and verifies
/// under the maker key; an unserved or malformed asset is `400`; a stale feed
/// of one asset is `503 PRICE_STALE` for that asset only.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_indicative_quotes_per_asset_and_feed_isolation() {
    let _serial = serial_test();
    let env = p35b_env(|c| {
        c.assets = p35b_assets_cfg(&["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZYS"]);
    });
    let now = env.clock.now_utc();
    let vk =
        VerifyingKey::from_bytes(&env.maker_root.maker_key().verifying_key().to_bytes()).unwrap();
    let mut mids = Vec::new();
    for tag in ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZYS"] {
        let ind = env.daemon.handle_indicative_quote(Some(tag), now).unwrap();
        assert_eq!(ind["payload"]["asset"], tag);
        assert_eq!(ind["payload"]["asset_status"], "OK");
        let mut pre = Vec::from(INDICATIVE_QUOTE_DOMAIN);
        pre.extend_from_slice(to_jcs_string(&ind["payload"]).unwrap().as_bytes());
        let sig: [u8; 64] = hex::decode(ind["signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        vk.verify(&pre, &Signature::from_bytes(&sig)).unwrap();
        mids.push(ind["payload"]["bid_e8"].as_str().unwrap().to_string());
    }
    mids.dedup();
    assert_eq!(mids.len(), 3, "each asset is priced from its own feed");
    // Absent asset = ZPH (pre-3.5b clients).
    assert_eq!(
        env.daemon.handle_indicative_quote(None, now).unwrap()["payload"]["asset"],
        "zephyr:ZPH"
    );
    for bad in [
        "zephyr:ZRS",
        "monero:XMR",
        "zephyr:zsd",
        "ZSD",
        "zephyr:ZEPH",
        "",
    ] {
        let e = env
            .daemon
            .handle_indicative_quote(Some(bad), now)
            .unwrap_err();
        assert_eq!(e.http_status_and_code().0, 400, "{bad:?}: {e}");
        let e = env
            .daemon
            .handle_quote("sol_to_zph", bad, Some(LAMPORTS_PER_SOL), None, now)
            .unwrap_err();
        assert_eq!(e.http_status_and_code().0, 400, "{bad:?}: {e}");
    }
    // Only ZPH is refreshed: after max_feed_age_s, ZSD and ZYS go stale alone.
    env.clock.advance(31);
    let later = env.clock.now_utc();
    env.daemon
        .update_asset_reference_feed("zephyr:ZPH", 5_000_000_000, later)
        .unwrap();
    assert!(
        env.daemon
            .handle_indicative_quote(Some("zephyr:ZPH"), later)
            .is_ok()
    );
    for tag in ["zephyr:ZSD", "zephyr:ZYS"] {
        let e = env
            .daemon
            .handle_indicative_quote(Some(tag), later)
            .unwrap_err();
        assert_eq!(e.http_status_and_code().0, 503, "{tag}: {e}");
        assert!(
            e.to_string().contains("PRICE_STALE") || e.to_string().contains("feed age"),
            "{tag}: {e}"
        );
    }
    // A feed update for an unserved asset is refused.
    assert!(
        env.daemon
            .update_asset_reference_feed("zephyr:ZRS", 1, later)
            .is_err()
    );
    // The announcement lists exactly the served assets.
    let (_, wire) = env.daemon.handle_announcement(later).unwrap();
    let ann = MakerAnnouncement::verify_with(&wire, &env.esc_id, 50, later, true).unwrap();
    let tags: Vec<String> = ann
        .assets
        .iter()
        .map(|a| {
            parnote_sdk_core::escrow::AssetChainTag::from_bytes(*a)
                .unwrap()
                .as_str()
                .to_string()
        })
        .collect();
    assert_eq!(tags, ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZYS"]);
}

/// The reserve-ratio policy widens and pauses only the covered assets, fails
/// closed on an unknown ratio, and blocks new swaps (not quotes alone).
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_reserve_ratio_policy_widen_and_pause() {
    let _serial = serial_test();
    let env = p35b_env(|c| {
        c.reserve_ratio_policy = Some(ReserveRatioPolicy {
            widen_below_bps: 40_000,
            extra_half_spread_bps: 100,
            pause_below_bps: 30_000,
            assets: vec![
                "zephyr:ZSD".into(),
                "zephyr:ZRS".into(),
                "zephyr:ZYS".into(),
            ],
        });
    });
    let now = env.clock.now_utc();
    // Unknown ratio: covered assets pause, ZPH (uncovered) quotes.
    for tag in ["zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"] {
        let e = env
            .daemon
            .handle_indicative_quote(Some(tag), now)
            .unwrap_err();
        assert_eq!(e.http_status_and_code().0, 503, "{tag}");
        assert!(e.to_string().contains("reserve ratio unavailable"), "{e}");
    }
    assert!(
        env.daemon
            .handle_indicative_quote(Some("zephyr:ZPH"), now)
            .is_ok()
    );

    let spread = |v: &Value| {
        let b: u64 = v["payload"]["bid_e8"].as_str().unwrap().parse().unwrap();
        let a: u64 = v["payload"]["ask_e8"].as_str().unwrap().parse().unwrap();
        (a - b) * 10_000 / b
    };
    env.daemon
        .set_asset_reserve_ratio("zephyr:ZSD", Some(54_959))
        .unwrap();
    let healthy = env
        .daemon
        .handle_indicative_quote(Some("zephyr:ZSD"), now)
        .unwrap();
    assert_eq!(healthy["payload"]["asset_status"], "OK");
    assert_eq!(healthy["payload"]["reserve_ratio_bps"], "54959");
    env.daemon
        .set_asset_reserve_ratio("zephyr:ZSD", Some(35_000))
        .unwrap();
    let widened = env
        .daemon
        .handle_indicative_quote(Some("zephyr:ZSD"), now)
        .unwrap();
    assert_eq!(widened["payload"]["asset_status"], "RESERVE_RATIO_WIDENED");
    assert!(
        spread(&widened) >= spread(&healthy) + 150,
        "{} vs {}",
        spread(&widened),
        spread(&healthy)
    );
    let q = env
        .daemon
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZSD",
            Some(LAMPORTS_PER_SOL),
            None,
            now,
        )
        .unwrap();
    assert_eq!(q.asset_status, "RESERVE_RATIO_WIDENED");
    assert_eq!(q.reserve_ratio_bps.as_deref(), Some("35000"));
    // A widened quote still initializes (the tolerance check uses the same spread).
    let (body, _) = p35b_init_body(&env, "zephyr:ZSD", "sol_to_zph", LAMPORTS_PER_SOL, 0);
    env.daemon
        .handle_swap_init(&body, now, env.clock.target_tip(), None)
        .unwrap();

    // Below the pause threshold: quotes and inits stop for ZSD only.
    let (body, _) = p35b_init_body(&env, "zephyr:ZSD", "zph_to_sol", LAMPORTS_PER_SOL, 1);
    env.daemon
        .set_asset_reserve_ratio("zephyr:ZSD", Some(29_999))
        .unwrap();
    let e = env
        .daemon
        .handle_indicative_quote(Some("zephyr:ZSD"), now)
        .unwrap_err();
    assert_eq!(e.http_status_and_code().0, 503);
    assert!(e.to_string().contains("below the pause threshold"), "{e}");
    let e = env
        .daemon
        .handle_swap_init(&body, now, env.clock.target_tip(), None)
        .unwrap_err();
    assert_eq!(e.http_status_and_code().0, 503, "{e}");
    assert!(
        env.daemon
            .handle_indicative_quote(Some("zephyr:ZPH"), now)
            .is_ok()
    );
    let status = env.daemon.status_snapshot(now);
    assert!(
        status["assets"]["zephyr:ZSD"]["quote_status"]
            .as_str()
            .unwrap()
            .contains("pause threshold"),
        "{status}"
    );
    assert_eq!(status["assets"]["zephyr:ZPH"]["quote_status"], "OK");
}

/// Per-asset inventory: a SOL -> ZSD swap fails closed until a ZSD balance is
/// observed (a ZPH balance does not count), respects the ZSD hot floor, and
/// counts target amounts already promised by pending ZSD negotiations.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_per_asset_inventory_fail_closed_and_floor() {
    let _serial = serial_test();
    let env = setup_env_with(50, true, |c| {
        c.assets = vec![
            AssetConfig {
                chain_tag: "zephyr:ZPH".into(),
                reference_feed_url: None,
                hot_floor_atomic: None,
                min_reference_price_e8: None,
                max_reference_price_e8: None,
            },
            AssetConfig {
                chain_tag: "zephyr:ZSD".into(),
                reference_feed_url: None,
                hot_floor_atomic: Some(50_000_000_000_000),
                min_reference_price_e8: None,
                max_reference_price_e8: None,
            },
        ];
    });
    let now = env.clock.now_utc();
    env.daemon
        .update_asset_reference_feed("zephyr:ZSD", 13_000_000_000, now)
        .unwrap();
    // ZPH balance observed (setup), ZSD not yet.
    let e = env
        .daemon
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZSD",
            Some(LAMPORTS_PER_SOL),
            None,
            now,
        )
        .unwrap_err();
    assert!(
        e.to_string()
            .contains("unlocked zephyr:ZSD balance not yet observed"),
        "{e}"
    );
    // The other direction needs no ZSD inventory.
    assert!(
        env.daemon
            .handle_quote(
                "zph_to_sol",
                "zephyr:ZSD",
                Some(LAMPORTS_PER_SOL),
                None,
                now
            )
            .is_ok()
    );
    // 1 SOL buys about 130 ZSD (1.3e14 atomic); floor 50 ZSD.
    env.daemon
        .update_target_inventory("zephyr:ZSD", 200_000_000_000_000);
    let (body, q) = p35b_init_body(&env, "zephyr:ZSD", "sol_to_zph", LAMPORTS_PER_SOL, 0);
    let target: u64 = q.target_amount.parse().unwrap();
    assert!(
        target > 100_000_000_000_000 && target < 150_000_000_000_000,
        "{target}"
    );
    env.daemon
        .handle_swap_init(&body, now, env.clock.target_tip(), None)
        .unwrap();
    // A second pending SOL -> ZSD would breach the floor: 200 - 130 - 130 < 50.
    let (body2, _) = p35b_init_body(&env, "zephyr:ZSD", "sol_to_zph", LAMPORTS_PER_SOL, 1);
    let e = env
        .daemon
        .handle_swap_init(&body2, now, env.clock.target_tip(), None)
        .unwrap_err();
    assert!(e.to_string().contains("zephyr:ZSD hot-wallet floor"), "{e}");
    // ZPH inventory is independent.
    let (body3, _) = p35b_init_body(&env, "zephyr:ZPH", "sol_to_zph", LAMPORTS_PER_SOL, 2);
    env.daemon
        .handle_swap_init(&body3, now, env.clock.target_tip(), None)
        .unwrap();
    let status = env.daemon.status_snapshot(now);
    assert_eq!(
        status["assets"]["zephyr:ZSD"]["reserved_atomic"],
        target.to_string()
    );
    assert_eq!(
        status["assets"]["zephyr:ZSD"]["hot_floor_atomic"],
        "50000000000000"
    );
}

/// Phase 3.5b audit R1 `P1-04`: a `SOL -> ZSD` swap that moved from
/// `pending` to `active` keeps its target amount reserved until its lock is
/// reflected in the target balance, so a second swap cannot breach
/// `hot_floor_atomic` (for ZSD and ZYS alike).
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_r1_active_unlocked_sol_to_target_swap_stays_reserved() {
    for asset in ["zephyr:ZSD", "zephyr:ZYS"] {
        let _serial = serial_test();
        let env = setup_env_with(50, true, |c| {
            c.assets = vec![
                AssetConfig {
                    chain_tag: "zephyr:ZPH".into(),
                    reference_feed_url: None,
                    hot_floor_atomic: None,
                    min_reference_price_e8: None,
                    max_reference_price_e8: None,
                },
                AssetConfig {
                    chain_tag: asset.into(),
                    reference_feed_url: None,
                    hot_floor_atomic: Some(50_000_000_000_000),
                    min_reference_price_e8: None,
                    max_reference_price_e8: None,
                },
            ];
        });
        let now = env.clock.now_utc();
        env.daemon
            .update_asset_reference_feed(asset, 13_000_000_000, now)
            .unwrap();
        env.daemon
            .update_target_inventory(asset, 200_000_000_000_000);
        let (body, q) = p35b_init_body(&env, asset, "sol_to_zph", LAMPORTS_PER_SOL, 0);
        let target: u64 = q.target_amount.parse().unwrap();
        let init = env
            .daemon
            .handle_swap_init(&body, now, env.clock.target_tip(), None)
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
                now,
                env.clock.target_tip(),
            )
            .unwrap();
        assert_eq!(
            (env.daemon.pending_count(), env.daemon.active_count()),
            (0, 1)
        );
        // A balance refresh before the lock is sent changes nothing.
        env.daemon
            .update_target_inventory(asset, 200_000_000_000_000);
        let status = env.daemon.status_snapshot(now);
        assert_eq!(
            status["assets"][asset]["reserved_atomic"],
            target.to_string(),
            "{asset}: the active, un-locked swap stays reserved"
        );
        // 200 - 130 (active, not locked) - 130 < 50: refused.
        let (body2, _) = p35b_init_body(&env, asset, "sol_to_zph", LAMPORTS_PER_SOL, 1);
        let e = env
            .daemon
            .handle_swap_init(&body2, now, env.clock.target_tip(), None)
            .unwrap_err();
        assert!(
            e.to_string().contains(&format!("{asset} hot-wallet floor")),
            "{asset}: {e}"
        );
    }
}

/// Opens and confirms one `SOL -> asset` swap (maker-Bob) and publishes its
/// `Open` escrow so the next maker step sends the target lock. `None` when
/// init or confirm is refused.
fn r2_open_active_sol_to_target(env: &TestEnv, asset: &str, key_index: u32) -> Option<String> {
    let now = env.clock.now_utc();
    let (body, _) = p35b_init_body(env, asset, "sol_to_zph", LAMPORTS_PER_SOL, key_index);
    let init = env
        .daemon
        .handle_swap_init(&body, now, env.clock.target_tip(), None)
        .ok()?;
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
            now,
            env.clock.target_tip(),
        )
        .ok()?;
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
    Some(init.swap_id_hex)
}

/// Audit R2 `R2-P1-01`: `step_active_swap` latching `lock_seen_epoch` runs
/// concurrently with every `MakerState`-holding reader of it
/// (`compute_live_inventory_locked` through `status_snapshot`,
/// `handle_swap_init` and `handle_swap_confirm`), with target balance
/// refreshes and with `confirm_swap_user`, and nothing deadlocks. Before the
/// fix the step held the per-entry `Mutex` while taking `MakerState`, and the
/// readers held `MakerState` while taking the per-entry `Mutex` (AB-BA). The
/// latch semantics survive: every locked swap stays reserved until two
/// target balance refreshes after its lock.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn r2_p1_01_concurrent_step_and_inventory_never_deadlock() {
    const SWAPS: u32 = 6;
    const ASSET: &str = "zephyr:ZSD";
    let _serial = serial_test();
    let env = Arc::new(p35b_env(|_| {}));
    let ids: Vec<String> = (0..SWAPS)
        .map(|k| r2_open_active_sol_to_target(&env, ASSET, k).expect("swap opens"))
        .collect();
    let stop = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = std::sync::mpsc::channel::<(String, bool)>();

    // One stepper per swap: the first step sends the target lock and latches
    // `lock_seen_epoch`; later steps re-check it.
    let start = Arc::new(std::sync::Barrier::new(ids.len() + 4));
    let mut handles = Vec::new();
    for id in &ids {
        let (env, id, tx, start) = (
            Arc::clone(&env),
            id.clone(),
            done_tx.clone(),
            Arc::clone(&start),
        );
        handles.push(thread::spawn(move || {
            start.wait();
            let mut locked = false;
            for _ in 0..4 {
                let r = env.daemon.step_active_swap(
                    &id,
                    env.wallet.clone(),
                    Some(env.wallet.clone()),
                    env.clock.now_utc(),
                );
                if let Ok(step) = r {
                    locked |= step.lock_tx_hash.is_some();
                }
            }
            tx.send((id, locked)).unwrap();
        }));
    }
    drop(done_tx);
    // Readers holding `MakerState` across `compute_live_inventory_locked`.
    {
        let (env, stop, start) = (Arc::clone(&env), Arc::clone(&stop), Arc::clone(&start));
        handles.push(thread::spawn(move || {
            start.wait();
            while !stop.load(Ordering::SeqCst) {
                let _ = env.daemon.status_snapshot(env.clock.now_utc());
            }
        }));
    }
    {
        let (env, stop, start) = (Arc::clone(&env), Arc::clone(&stop), Arc::clone(&start));
        handles.push(thread::spawn(move || {
            start.wait();
            let mut k = 100u32;
            while !stop.load(Ordering::SeqCst) && k < 108 {
                let _ = r2_open_active_sol_to_target(&env, "zephyr:ZYS", k);
                k += 1;
            }
        }));
    }
    // Target balance refreshes bump the epoch the steppers latch.
    {
        let (env, stop, start) = (Arc::clone(&env), Arc::clone(&stop), Arc::clone(&start));
        handles.push(thread::spawn(move || {
            start.wait();
            while !stop.load(Ordering::SeqCst) {
                env.daemon
                    .update_target_inventory(ASSET, 10_000_000_000_000_000);
                thread::yield_now();
            }
        }));
    }
    // `confirm_swap_user` takes `MakerState` then the per-swap session.
    {
        let (env, stop, start, ids) = (
            Arc::clone(&env),
            Arc::clone(&stop),
            Arc::clone(&start),
            ids.clone(),
        );
        handles.push(thread::spawn(move || {
            start.wait();
            while !stop.load(Ordering::SeqCst) {
                for id in &ids {
                    let _ = env.daemon.confirm_swap_user(
                        id,
                        CommonUserConfirmation::RefundFromReadyWithoutFullTimer,
                    );
                }
                thread::yield_now();
            }
        }));
    }

    let mut locked = 0;
    for _ in 0..ids.len() {
        let (id, l) = done_rx
            .recv_timeout(Duration::from_secs(120))
            .expect("R2-P1-01: a stepper made no progress (deadlock)");
        assert!(l, "swap {id} sent its target lock");
        locked += 1;
    }
    stop.store(true, Ordering::SeqCst);
    let (fin_tx, fin_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        for h in handles {
            h.join().unwrap();
        }
        fin_tx.send(()).unwrap();
    });
    fin_rx
        .recv_timeout(Duration::from_secs(120))
        .expect("R2-P1-01: a reader made no progress (deadlock)");
    assert_eq!(locked, SWAPS);

    // Latch semantics: after the steppers latched, two further balance
    // refreshes reflect every lock and release its reservation.
    env.daemon
        .update_target_inventory(ASSET, 10_000_000_000_000_000);
    env.daemon
        .update_target_inventory(ASSET, 10_000_000_000_000_000);
    let status = env.daemon.status_snapshot(env.clock.now_utc());
    assert_eq!(status["assets"][ASSET]["reserved_atomic"], "0", "{status}");
}

/// Phase 3.5b audit R1 `P1-06`: a sidecarless WAL recovery of a `SOL -> ZSD`
/// swap derives the wire asset from the WAL-authenticated session (not from
/// the missing sidecar `terms_hex`), repopulates `terms_hex`, and the resumed
/// swap still locks in ZSD.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_r1_sidecarless_wal_recovery_resolves_wire_asset() {
    let _serial = serial_test();
    let env = p35b_env(|_| {});
    let now = env.clock.now_utc();
    let (body, _) = p35b_init_body(&env, "zephyr:ZSD", "sol_to_zph", LAMPORTS_PER_SOL, 0);
    let init = env
        .daemon
        .handle_swap_init(&body, now, env.clock.target_tip(), None)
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
            now,
            env.clock.target_tip(),
        )
        .unwrap();

    // Lose the sidecar and restart: boot recovery finds no sidecar, so the
    // operator recovers the swap from the WAL alone.
    let data_dir = env._tmp.path().join("maker-data");
    let head_dir = env._tmp.path().join("maker-head");
    std::fs::remove_file(
        data_dir
            .join("swaps")
            .join(format!("{}.json", init.swap_id_hex)),
    )
    .unwrap();
    let mut cfg = MakerConfig::dev_default(data_dir, head_dir, env.esc_id.to_base58(), 50);
    cfg.include_oracle_memo = true;
    cfg.pow_bits = 4;
    cfg.assets = p35b_assets_cfg(&["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]);
    let maker_client = Arc::clone(&env.maker_client);
    drop(env.daemon);
    let daemon = MakerDaemon::new(
        cfg,
        &env.maker_root,
        Arc::clone(&maker_client),
        "MAKER_ZPH_ADDR".into(),
        maker_client.wallet_public_solana_address(),
        None,
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    assert!(
        daemon.active_swap_ids().is_empty(),
        "no sidecar, no boot resume"
    );
    daemon
        .resume_swap_from_wal(
            init.swap_id_hex.clone(),
            SwapDirection::SolToZph,
            LAMPORTS_PER_SOL,
            "taker-1".into(),
            CommonT0Profile::MakerBobForSolTaker,
        )
        .unwrap();
    let (wire, terms_hex) = daemon.active_swap_wire_asset(&init.swap_id_hex).unwrap();
    assert_eq!(wire.as_deref(), Some("ZSD"));
    assert_eq!(
        terms_hex, init.terms_hex,
        "terms_hex repopulated from the WAL"
    );

    // The resumed swap locks in ZSD (the lock send names the session's asset).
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
    let step = daemon
        .step_active_swap(
            &init.swap_id_hex,
            env.wallet.clone(),
            Some(env.wallet.clone()),
            env.clock.now_utc(),
        )
        .unwrap();
    assert_eq!(step.action, CommonSwapAction::Lock);
    assert!(step.lock_tx_hash.is_some());
}

/// Phase 3.5b audit R1 `P1-05`: at the largest valid widening
/// (`half_spread_bps = 150`, `extra_half_spread_bps = 40`), `GET
/// /quote/indicative` answers `200` with `RESERVE_RATIO_WIDENED` for every
/// asset (four different mids) and `(ask - bid) * 10_000 <= bid * 500`.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_r1_widened_indicative_quote_http_200_within_cap() {
    let _serial = serial_test();
    let all = ["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"];
    let env = p35b_env(|c| {
        c.half_spread_bps = 150;
        c.reserve_ratio_policy = Some(ReserveRatioPolicy {
            widen_below_bps: 45_000,
            extra_half_spread_bps: 40,
            pause_below_bps: 40_000,
            assets: all.iter().map(|t| (*t).into()).collect(),
        });
    });
    for t in all {
        env.daemon.set_asset_reserve_ratio(t, Some(42_000)).unwrap();
    }
    let clock_api: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut server =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), clock_api).unwrap();
    let base = server.base_url();
    for t in all {
        let r = ureq::get(&format!("{base}/quote/indicative?asset={t}"))
            .call()
            .unwrap_or_else(|e| panic!("{t}: {e}"));
        assert_eq!(r.status(), 200, "{t}");
        let v: Value = r.into_json().unwrap();
        assert_eq!(v["payload"]["asset_status"], "RESERVE_RATIO_WIDENED", "{t}");
        let bid: u128 = v["payload"]["bid_e8"].as_str().unwrap().parse().unwrap();
        let ask: u128 = v["payload"]["ask_e8"].as_str().unwrap().parse().unwrap();
        assert!(
            (ask - bid) * 10_000 <= bid * 500,
            "{t}: bid {bid} ask {ask}"
        );
    }
    server.stop();
}

/// Phase 3.5b audit R1 Carbon `P2-02`: a feed document moves the reserve
/// ratio only together with an accepted price sample; a rejected document
/// (here out of the per-asset sanity band) leaves it unchanged, and an
/// explicit `None` clears it (covered assets then pause).
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_r1_reserve_ratio_moves_only_with_accepted_feed_samples() {
    let _serial = serial_test();
    let env = p35b_env(|c| {
        c.reserve_ratio_policy = Some(ReserveRatioPolicy {
            widen_below_bps: 40_000,
            extra_half_spread_bps: 50,
            pause_below_bps: 30_000,
            assets: vec!["zephyr:ZSD".into()],
        });
        for a in c.assets.iter_mut().filter(|a| a.chain_tag == "zephyr:ZSD") {
            a.max_reference_price_e8 = Some(20_000_000_000);
        }
    });
    let now = env.clock.now_utc();
    let status = |env: &TestEnv| {
        env.daemon
            .handle_indicative_quote(Some("zephyr:ZSD"), now)
            .map(|v| v["payload"]["asset_status"].as_str().unwrap().to_string())
    };
    env.daemon
        .apply_asset_feed_doc("zephyr:ZSD", 13_000_000_000, Some(54_959), now)
        .unwrap();
    assert_eq!(status(&env).unwrap(), "OK");
    // Out of the ZSD band (max 2e10): rejected, ratio untouched.
    assert!(
        env.daemon
            .apply_asset_feed_doc("zephyr:ZSD", 25_000_000_000, Some(35_000), now)
            .is_err()
    );
    assert_eq!(
        status(&env).unwrap(),
        "OK",
        "a rejected document never widens"
    );
    // An accepted document moves the ratio.
    env.daemon
        .apply_asset_feed_doc("zephyr:ZSD", 13_000_000_000, Some(35_000), now)
        .unwrap();
    assert_eq!(status(&env).unwrap(), "RESERVE_RATIO_WIDENED");
    // An explicit `None` clears it even on a rejected sample: fail closed.
    assert!(
        env.daemon
            .apply_asset_feed_doc("zephyr:ZSD", 25_000_000_000, None, now)
            .is_err()
    );
    let e = status(&env).unwrap_err();
    assert!(e.to_string().contains("reserve ratio unavailable"), "{e}");
}

/// Config validation of the Phase 3.5b keys, and older config files without
/// them still parse (ZPH only).
#[test]
fn p35b_config_validation() {
    let _serial = serial_test();
    let tmp = tempfile::tempdir().unwrap();
    let base = || {
        MakerConfig::dev_default(
            tmp.path().join("d"),
            tmp.path().join("h"),
            "11111111111111111111111111111112".into(),
            10,
        )
    };
    let c = base();
    assert_eq!(
        c.effective_assets()
            .iter()
            .map(|a| a.chain_tag.as_str())
            .collect::<Vec<_>>(),
        ["zephyr:ZPH"]
    );
    assert_eq!(c.hot_floor_for("zephyr:ZPH"), c.zph_hot_floor_atomic);
    assert_eq!(c.wire_asset_for("zephyr:ZSD"), None);
    let mut v = serde_json::to_value(base()).unwrap();
    v.as_object_mut().unwrap().remove("assets");
    v.as_object_mut().unwrap().remove("reserve_ratio_policy");
    let back: MakerConfig = serde_json::from_value(v).unwrap();
    assert!(back.assets.is_empty() && back.reserve_ratio_policy.is_none());

    for bad in ["zephyr:zsd", "ZSD", "zephyr:ZEPH", "bitcoin:BTC"] {
        let mut c = base();
        c.assets = p35b_assets_cfg(&[bad]);
        assert!(
            c.validate()
                .unwrap_err()
                .to_string()
                .contains("not an enabled asset"),
            "{bad}"
        );
    }
    // monero:XMR: devnet builds only, env = "dev" only, and alone.
    let mut c = base();
    c.assets = p35b_assets_cfg(&["monero:XMR"]);
    assert_eq!(
        c.validate().is_ok(),
        cfg!(feature = "devnet"),
        "XMR alone on dev"
    );
    if cfg!(feature = "devnet") {
        assert_eq!(c.wire_asset_for("monero:XMR"), Some("XMR"));
        c.env = "prod".into();
        assert!(c.validate().unwrap_err().to_string().contains("env"));
        let mut mixed = base();
        mixed.assets = p35b_assets_cfg(&["zephyr:ZPH", "monero:XMR"]);
        assert!(
            mixed
                .validate()
                .unwrap_err()
                .to_string()
                .contains("only served asset")
        );
    } else {
        assert!(
            c.validate()
                .unwrap_err()
                .to_string()
                .contains("not an enabled asset")
        );
    }
    let mut c = base();
    c.assets = p35b_assets_cfg(&["zephyr:ZSD", "zephyr:ZSD"]);
    assert!(c.validate().unwrap_err().to_string().contains("twice"));
    let mut c = base();
    c.assets = p35b_assets_cfg(&["zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]);
    c.validate().unwrap();
    assert_eq!(c.wire_asset_for("zephyr:ZYS"), Some("ZYS"));
    assert!(!c.serves_asset("zephyr:ZPH"), "an explicit list is exact");
    let policy = |w, e, p| ReserveRatioPolicy {
        widen_below_bps: w,
        extra_half_spread_bps: e,
        pause_below_bps: p,
        assets: vec!["zephyr:ZSD".into()],
    };
    for (pol, what) in [
        (
            policy(30_000, 50, 40_000),
            "pause_below_bps <= widen_below_bps",
        ),
        (policy(0, 0, 0), "0 < widen_below_bps"),
        (policy(40_000, 240, 30_000), "<= 190"),
        (policy(40_000, 166, 30_000), "<= 190"),
    ] {
        c.reserve_ratio_policy = Some(pol);
        assert!(
            c.validate().unwrap_err().to_string().contains(what),
            "{what}"
        );
    }
    c.reserve_ratio_policy = Some(ReserveRatioPolicy {
        assets: vec!["zephyr:ZPH".into()],
        ..policy(40_000, 50, 30_000)
    });
    assert!(
        c.validate()
            .unwrap_err()
            .to_string()
            .contains("does not serve")
    );
    c.reserve_ratio_policy = Some(policy(40_000, 50, 30_000));
    c.validate().unwrap();
}

/// Over HTTP (the wallet's view): each served asset quotes, an unserved asset
/// is `400 INVALID_REQUEST`, and a reserve-ratio pause is `503 PAUSED` with
/// its own public message (no internal detail).
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_http_indicative_quotes_and_asset_pause_body() {
    let _serial = serial_test();
    let env = p35b_env(|c| {
        c.assets = p35b_assets_cfg(&["zephyr:ZPH", "zephyr:ZSD", "zephyr:ZRS", "zephyr:ZYS"]);
        c.reserve_ratio_policy = Some(ReserveRatioPolicy {
            widen_below_bps: 45_000,
            extra_half_spread_bps: 50,
            pause_below_bps: 40_000,
            assets: vec![
                "zephyr:ZSD".into(),
                "zephyr:ZRS".into(),
                "zephyr:ZYS".into(),
            ],
        });
    });
    for t in ["zephyr:ZSD", "zephyr:ZRS"] {
        env.daemon.set_asset_reserve_ratio(t, Some(54_959)).unwrap();
    }
    env.daemon
        .set_asset_reserve_ratio("zephyr:ZYS", Some(39_000))
        .unwrap();
    let clock_api: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut server =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), clock_api).unwrap();
    let base = server.base_url();
    let get = |q: &str| match ureq::get(&format!("{base}/quote/indicative{q}")).call() {
        Ok(r) => (r.status(), r.into_json::<Value>().unwrap()),
        Err(ureq::Error::Status(c, r)) => (c, r.into_json::<Value>().unwrap()),
        Err(e) => panic!("{e}"),
    };
    for (q, tag) in [
        ("", "zephyr:ZPH"),
        ("?asset=zephyr:ZPH", "zephyr:ZPH"),
        ("?asset=zephyr:ZSD", "zephyr:ZSD"),
        ("?asset=zephyr:ZRS", "zephyr:ZRS"),
    ] {
        let (code, v) = get(q);
        assert_eq!(
            (code, v["payload"]["asset"].as_str()),
            (200, Some(tag)),
            "{q}"
        );
    }
    let (code, v) = get("?asset=zephyr:ZSD");
    assert_eq!(
        (code, &v["payload"]["reserve_ratio_bps"]),
        (200, &json!("54959"))
    );
    let (code, v) = get("?asset=zephyr:ZYS");
    assert_eq!(code, 503);
    assert_eq!(v["error"]["code"], "PAUSED");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("reserve ratio"),
        "{v}"
    );
    assert!(!v.to_string().contains("39000"), "no internal detail: {v}");
    for bad in ["?asset=monero:XMR", "?asset=zephyr:zsd", "?asset=ZSD"] {
        let (code, v) = get(bad);
        assert_eq!(
            (code, v["error"]["code"].as_str()),
            (400, Some("INVALID_REQUEST")),
            "{bad}"
        );
    }
    server.stop();
}

/// Live finding of the Phase 3.5b smoke (the Gate 3 "transient" confirm
/// `400`): a taker whose own tip read is a block ahead of the maker's cached
/// tip sent `zeph_height_hint = tip + 1`, and the confirm-time
/// `check_agreed_terms` (`hint <= tip`) refused it. The maker now clamps the
/// hint to its tip at init (a lower hint only widens the rescan) and refuses a
/// hint older than `INIT_HINT_MAX_AGE` (15) blocks at init with a clear `400`,
/// leaving 15 blocks of headroom before the SDK's 30-block cutoff (audit R1
/// `P1-03`).
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_taker_hint_ahead_of_maker_tip_is_clamped_and_stale_hint_refused() {
    let _serial = serial_test();
    let env = p35b_env(|_| {});
    let tip = env.clock.target_tip();
    for (ahead, idx) in [(1u64, 0u32), (3, 1)] {
        let (body, _) = p35b_init_body_hint(
            &env,
            "zephyr:ZSD",
            "sol_to_zph",
            LAMPORTS_PER_SOL,
            idx,
            tip + ahead,
        );
        let init = env
            .daemon
            .handle_swap_init(&body, env.clock.now_utc(), tip, None)
            .unwrap();
        let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
        assert_eq!(terms.zeph_height_hint, tip, "clamped to the maker's tip");
        let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
        let maker_poks = parnote_ffi_common::types::CommonPartyPoks {
            spend_pok_hex: init.maker_poks.spend_pok_hex.clone(),
            view_pok_hex: init.maker_poks.view_pok_hex.clone(),
        };
        env.taker_client
            .check_agreed_terms(
                CommonRole::Alice,
                ffi_terms.clone(),
                maker_poks,
                CommonT0Profile::MakerBobForSolTaker,
                tip + ahead,
            )
            .unwrap();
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
                tip,
            )
            .unwrap();
    }
    for age in [16u64, 20, 30, 31] {
        let (body, _) = p35b_init_body_hint(
            &env,
            "zephyr:ZSD",
            "sol_to_zph",
            LAMPORTS_PER_SOL,
            2,
            tip - age,
        );
        let e = env
            .daemon
            .handle_swap_init(&body, env.clock.now_utc(), tip, None)
            .unwrap_err();
        assert_eq!(e.http_status_and_code().0, 400, "age {age}");
        assert!(
            e.to_string().contains("zeph_height_hint")
                && e.to_string().contains("more than 15 blocks"),
            "age {age}: {e}"
        );
    }
    let pending_before = env.daemon.pending_count();
    let (body, _) = p35b_init_body_hint(
        &env,
        "zephyr:ZSD",
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        3,
        tip - INIT_HINT_MAX_AGE,
    );
    env.daemon
        .handle_swap_init(&body, env.clock.now_utc(), tip, None)
        .unwrap();
    assert_eq!(
        env.daemon.pending_count(),
        pending_before + 1,
        "a hint exactly 15 blocks old is accepted"
    );
}

/// Phase 3.5b audit R1 `P1-03`: `/swap/confirm` checks the agreed terms
/// against the maker's live target tip, not the tip frozen at init. A hint
/// accepted at init (15 blocks old) still confirms 10 blocks later, but not
/// once the live tip has moved past the SDK's 30-block cutoff.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn p35b_r1_confirm_checks_hint_against_live_target_tip() {
    let _serial = serial_test();
    let env = p35b_env(|_| {});
    let tip = env.clock.target_tip();
    let confirm = |idx: u32, live_tip: u64| {
        let (body, _) = p35b_init_body_hint(
            &env,
            "zephyr:ZSD",
            "sol_to_zph",
            LAMPORTS_PER_SOL,
            idx,
            tip - INIT_HINT_MAX_AGE,
        );
        let init = env
            .daemon
            .handle_swap_init(&body, env.clock.now_utc(), tip, None)
            .unwrap();
        let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
        assert_eq!(terms.zeph_height_hint, tip - INIT_HINT_MAX_AGE);
        let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
        let taker_poks = env
            .taker_client
            .prove_swap_keys(CommonRole::Alice, ffi_terms)
            .unwrap();
        env.daemon.handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init.swap_id_hex.clone(),
                session_token: init.session_token,
                taker_poks: SwapPoksWire {
                    spend_pok_hex: taker_poks.spend_pok_hex,
                    view_pok_hex: taker_poks.view_pok_hex,
                },
            },
            env.clock.now_utc(),
            live_tip,
        )
    };
    confirm(0, tip + 10).expect("25 blocks old at confirm: inside the SDK window");
    let e = confirm(1, tip + 16).expect_err("31 blocks old at the live tip");
    assert_eq!(e.http_status_and_code().0, 400, "{e}");
}

/// Track 2 T2.2 (`Carbon S3 H-4`, `Fable S3 H1, M1, M5`):
/// - 500 bogus PoW submissions never mutate `global_count` or `soft_ip_buckets`
///   and never starve an honest client.
/// - Malformed `CF-Connecting-IP` headers are rejected with 400.
/// - Distinct IPv6 `/128` addresses inside the same `/56` share one rate-limit
///   bucket and hit 429 on the 31st request.
/// - `/swap/init` rejects `signed_quote.quote_id != pow.nonce_hex`.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn track2_t2_2_pow_stateless_ipv6_subnet_malformed_header_and_quote_binding() {
    let _serial = serial_test();
    let mk = [0x42u8; 32];
    let mut gate = parnote_maker::pow::PowGate::new(mk, 4, 120);
    gate.global_per_min_cap = 100;
    let req_hash = [0x77u8; 32];

    // 1. 500 bogus PoW attempts leave zero state mutation and do not starve a real client.
    for i in 0u32..500 {
        let bogus = parnote_maker::pow::PowSolution {
            nonce_hex: hex::encode([i as u8; 16]),
            solution_hex: hex::encode([0u8; 8]),
        };
        let err = gate
            .verify_and_consume(&bogus, &req_hash, START_TS, Some("203.0.113.10"))
            .unwrap_err();
        assert_eq!(err.http_status_and_code().0, 401);
        assert_eq!(err.http_status_and_code().1, "POW_INVALID");
    }
    assert_eq!(gate.global_count(), 0);
    assert_eq!(gate.soft_ip_bucket_count(), 0);

    // 2. Malformed forwarded IP headers are rejected with 400 INVALID_REQUEST.
    for bad_ip in ["1.2.3.4, 5.6.7.8", "not-an-ip", "203.0.113.10:8080"] {
        let ch = gate.issue_challenge(START_TS, &mut OsRng);
        let nonce: [u8; 16] = hex::decode(&ch.nonce_hex).unwrap().try_into().unwrap();
        let sol = solve_pow(&mk, &nonce, &req_hash, ch.pow_bits);
        let err = gate
            .verify_and_consume(
                &parnote_maker::pow::PowSolution {
                    nonce_hex: ch.nonce_hex,
                    solution_hex: hex::encode(sol),
                },
                &req_hash,
                START_TS,
                Some(bad_ip),
            )
            .unwrap_err();
        assert_eq!(err.http_status_and_code().0, 400, "bad_ip={bad_ip}");
        assert_eq!(err.http_status_and_code().1, "INVALID_REQUEST");
    }
    assert_eq!(gate.global_count(), 0);

    // 3. IPv6 /128 rotation inside a single /56 shares ONE bucket and trips 429 on #31.
    for i in 1u16..=30 {
        let ch = gate.issue_challenge(START_TS, &mut OsRng);
        let nonce: [u8; 16] = hex::decode(&ch.nonce_hex).unwrap().try_into().unwrap();
        let sol = solve_pow(&mk, &nonce, &req_hash, ch.pow_bits);
        let v6 = format!("2001:db8:abcd:1200::{i:x}");
        let tok = gate
            .verify_and_consume(
                &parnote_maker::pow::PowSolution {
                    nonce_hex: ch.nonce_hex,
                    solution_hex: hex::encode(sol),
                },
                &req_hash,
                START_TS,
                Some(&v6),
            )
            .unwrap();
        assert_eq!(tok.len(), 32);
    }
    assert_eq!(
        gate.soft_ip_bucket_count(),
        1,
        "all 30 /128s inside 2001:db8:abcd:1200::/56 must collapse to 1 bucket"
    );
    let ch31 = gate.issue_challenge(START_TS, &mut OsRng);
    let nonce31: [u8; 16] = hex::decode(&ch31.nonce_hex).unwrap().try_into().unwrap();
    let sol31 = solve_pow(&mk, &nonce31, &req_hash, ch31.pow_bits);
    let rl_err = gate
        .verify_and_consume(
            &parnote_maker::pow::PowSolution {
                nonce_hex: ch31.nonce_hex,
                solution_hex: hex::encode(sol31),
            },
            &req_hash,
            START_TS,
            Some("2001:db8:abcd:12ff::9999"),
        )
        .unwrap_err();
    assert_eq!(rl_err.http_status_and_code().0, 429);

    // 4. SignedQuoteEcho quote_id != pow.nonce_hex MUST be rejected on /swap/init.
    let env = setup_env(50, true);
    let q1 = env
        .daemon
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            START_TS,
        )
        .unwrap();
    let q2 = env
        .daemon
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            START_TS,
        )
        .unwrap();
    let offer = env.taker_client.new_swap_offer(CommonRole::Alice).unwrap();
    let mut mismatched = json!({
        "quote_id": q1.quote_id,
        "signed_quote": q1.signed_quote,
        "direction": "sol_to_zph",
        "asset": "zephyr:ZPH",
        "payout_amount": q1.payout_amount,
        "target_amount": q1.target_amount,
        "opening": "open_swap_public",
        "taker_auth_pubkey": env.taker_client.wallet_swap_auth_address(CommonRole::Alice, 0),
        "taker_offer": {
            "spend_pub_hex": offer.spend_pub_hex,
            "view_pub_hex": offer.view_pub_hex,
            "salt_hex": offer.salt_hex,
        },
        "zeph_height_hint": env.clock.target_tip(),
        "include_oracle_memo": true,
        "pow": { "nonce_hex": q2.pow_challenge.nonce_hex }
    });
    let rh: [u8; 32] = Sha256::digest(to_jcs_string(&mismatched).unwrap().as_bytes()).into();
    let mk_env = env.maker_root.maker_key().verifying_key().to_bytes();
    let n2: [u8; 16] = hex::decode(&q2.pow_challenge.nonce_hex)
        .unwrap()
        .try_into()
        .unwrap();
    mismatched["pow"]["solution_hex"] = json!(hex::encode(solve_pow(
        &mk_env,
        &n2,
        &rh,
        q2.pow_challenge.pow_bits
    )));
    let err = env
        .daemon
        .handle_swap_init(&mismatched, START_TS, env.clock.target_tip(), None)
        .unwrap_err();
    assert_eq!(err.http_status_and_code().0, 400);
    assert_eq!(err.http_status_and_code().1, "INVALID_REQUEST");
}

/// Track 2 T2.3 (`Carbon S3 H-2, H-3`, `Fable S3 M3, M4`, `Razzor SVC-D-02`):
/// - Concurrent `ZphToSol` swaps reserve SOL outflow against
///   `sol_balance - min_sol_reserve_lamports` and fail closed on over-commit.
/// - Sponsor transactions missing `SetComputeUnitLimit` on `tx1` or `tx2` fail closed.
/// - Sponsor nullifier reuse (leased or spent on-chain) fails closed.
/// - `/swap/sponsor` fails closed when live SOL falls below `min_sol_reserve_lamports`.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn track2_t2_3_sol_outflow_reservation_sponsor_cu_limit_nullifier_and_reserve() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let mut cfg = MakerConfig::dev_default(
        env._tmp.path().join("t23-d"),
        env._tmp.path().join("t23-h"),
        env.esc_id.to_base58(),
        50,
    );
    cfg.pow_bits = 4;
    cfg.min_sol_reserve_lamports = 2 * LAMPORTS_PER_SOL;
    cfg.max_locked_sol_lamports = 10 * LAMPORTS_PER_SOL;
    cfg.exposure_cap_lamports = 15 * LAMPORTS_PER_SOL;
    let daemon = MakerDaemon::new(
        cfg,
        &env.maker_root,
        Arc::clone(&env.maker_client),
        "MAKER_ZPH".into(),
        env.maker_client.wallet_public_solana_address(),
        None,
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    daemon
        .update_reference_feed(5_000_000_000, START_TS)
        .unwrap();
    // 5 SOL balance - 2 SOL min_sol_reserve = 3 SOL usable outflow.
    daemon.update_inventory(5 * LAMPORTS_PER_SOL, 10_000_000_000_000_000);

    let make_z2s = |payout: u64, kidx: u32| {
        let q = daemon
            .handle_quote("zph_to_sol", "zephyr:ZPH", Some(payout), None, START_TS)
            .unwrap();
        let offer = env.taker_client.new_swap_offer(CommonRole::Bob).unwrap();
        let mut b = json!({
            "quote_id": q.quote_id,
            "signed_quote": q.signed_quote,
            "direction": "zph_to_sol",
            "asset": "zephyr:ZPH",
            "payout_amount": q.payout_amount,
            "target_amount": q.target_amount,
            "opening": "open_swap_public",
            "taker_auth_pubkey": env.taker_client.wallet_swap_auth_address(CommonRole::Bob, kidx),
            "taker_offer": {
                "spend_pub_hex": offer.spend_pub_hex,
                "view_pub_hex": offer.view_pub_hex,
                "salt_hex": offer.salt_hex,
            },
            "zeph_height_hint": env.clock.target_tip(),
            "include_oracle_memo": true,
            "pow": { "nonce_hex": q.pow_challenge.nonce_hex }
        });
        let rh: [u8; 32] = Sha256::digest(to_jcs_string(&b).unwrap().as_bytes()).into();
        let mk = env.maker_root.maker_key().verifying_key().to_bytes();
        let nonce: [u8; 16] = hex::decode(&q.pow_challenge.nonce_hex)
            .unwrap()
            .try_into()
            .unwrap();
        b["pow"]["solution_hex"] = json!(hex::encode(solve_pow(
            &mk,
            &nonce,
            &rh,
            q.pow_challenge.pow_bits
        )));
        b
    };

    // First 2 SOL ZphToSol fits inside 3 SOL usable -> succeeds.
    let b1 = make_z2s(2 * LAMPORTS_PER_SOL, 0);
    daemon
        .handle_swap_init(&b1, START_TS, env.clock.target_tip(), None)
        .unwrap();
    // Second concurrent 2 SOL ZphToSol (4 SOL > 3 SOL usable) MUST fail closed!
    let b2 = make_z2s(2 * LAMPORTS_PER_SOL, 1);
    let err = daemon
        .handle_swap_init(&b2, START_TS, env.clock.target_tip(), None)
        .unwrap_err();
    assert_eq!(err.http_status_and_code().0, 503);
    assert_eq!(err.http_status_and_code().1, "CAPACITY_EXHAUSTED");

    // SponsorController checks: missing SetComputeUnitLimit + leased/spent nullifier.
    let (body, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("create_swap"),
        true,
        2,
    );
    let init = env
        .daemon
        .handle_swap_init(&body, START_TS, env.clock.target_tip(), None)
        .unwrap();
    let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
    let addrs = terms.addresses(&env.esc_id);
    let dep = EscrowDeployment::new(env.esc_id, 50, Pubkey([0x33; 32])).unwrap();
    let pool_accounts = PoolAccounts::new(Pubkey([0x11; 32]), Pubkey([0x12; 32]));
    let maker_payer = address(&env.maker_root.solana_main_account());
    let maker_fee_rec = Pubkey([0x44; 32]);
    let pk = Groth16::<Bn254>::generate_random_parameters_with_reduction(
        SevenPublicTestCircuit {
            publics: [Fr::from(0u64); 7],
        },
        &mut OsRng,
    )
    .unwrap();
    let vk = pk.vk.clone();
    let verifier = Arc::new(ArkGroth16Verifier::from_verifying_key(&vk));
    let mut ctrl = SponsorController::new(
        maker_payer,
        maker_fee_rec,
        dep,
        100_000_000,
        20_000_000,
        Some(verifier),
    );
    let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, 50).unwrap();
    let vault_req = terms.payout_amount + df + terms.claim_stipend;
    let ctx = SponsorChainContext {
        pool_program_id: pool_accounts.program_id,
        root_history: pool_accounts.root_history,
        frozen_alt_key: None,
        state_rent_lamports: 3_674_880,
        rent_min_0_lamports: 890_880,
        gas_and_tip_lamports: 1_000_000,
        known_roots: vec![[0x01; 32]],
        spent_nullifiers: vec![],
        recent_blockhashes: vec![[0x44; 32]],
    };
    let min_fee =
        ctx.state_rent_lamports + 2 * ctx.rent_min_0_lamports + ctx.gas_and_tip_lamports + 100;
    let args = TransactArgs {
        proof: [0u8; 128],
        root: [0x01; 32],
        nf_0: [0x21; 32],
        nf_1: [0x22; 32],
        cm_0: [0x04; 32],
        cm_1: [0x05; 32],
        public_in: 0,
        public_out: vault_req,
        fee: min_fee,
        flags: FLAG_HAS_ADAPTER_DATA_HASH | FLAG_BIND_FEE_RECIPIENT,
        root_index: 0,
        ct_0: [0u8; 89],
        ct_1: [0u8; 89],
        adapter_data_hash: Some(addrs.terms_hash),
    };
    let (valid_tx1, valid_tx2, tip) = build_sponsor_txs_with_real_groth16(
        &pk,
        &dep,
        &pool_accounts,
        &maker_payer,
        &maker_fee_rec,
        &terms,
        args.clone(),
        false,
        false,
    );

    // 1. tx1 without SetComputeUnitLimit MUST fail closed.
    let raw_create_ix = eix::create_swap(&dep, &maker_payer, &terms, &addrs);
    let no_cu_tx1 = Transaction::unsigned(
        Message::compile_v0(&maker_payer, &[raw_create_ix], &[], [0x44; 32]).unwrap(),
    )
    .serialize();
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-cu1".into(),
                create_swap_wire: no_cu_tx1,
                fund_swap_wire: valid_tx2.clone(),
                tip_tx_wire: Some(tip.clone()),
            },
            &ctx,
        )
        .is_err(),
        "tx1 missing SetComputeUnitLimit must be rejected"
    );

    // 2. tx2 without SetComputeUnitLimit MUST fail closed.
    let raw_fund_ix = eix::fund_swap_from_pool(
        &dep,
        &pool_accounts,
        &maker_payer,
        &addrs,
        &args,
        &maker_fee_rec,
    )
    .unwrap();
    let no_cu_tx2 = Transaction::unsigned(
        Message::compile_v0(&maker_payer, &[raw_fund_ix], &[], [0x44; 32]).unwrap(),
    )
    .serialize();
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-cu2".into(),
                create_swap_wire: valid_tx1.clone(),
                fund_swap_wire: no_cu_tx2,
                tip_tx_wire: Some(tip.clone()),
            },
            &ctx,
        )
        .is_err(),
        "tx2 missing SetComputeUnitLimit must be rejected"
    );

    // 3. On-chain live nullifier checker reporting nf_0 spent MUST fail closed.
    let mut ctrl_checked = SponsorController::new(
        maker_payer,
        maker_fee_rec,
        dep,
        100_000_000,
        20_000_000,
        Some(Arc::new(ArkGroth16Verifier::from_verifying_key(&vk))),
    );
    ctrl_checked.set_nullifier_checker(Arc::new(|nf: &[u8; 32]| Ok(*nf == [0x21; 32])));
    assert!(
        ctrl_checked
            .verify_request(
                &SponsorRequest {
                    requester_id: "req-nf".into(),
                    create_swap_wire: valid_tx1.clone(),
                    fund_swap_wire: valid_tx2.clone(),
                    tip_tx_wire: Some(tip.clone()),
                },
                &ctx,
            )
            .is_err(),
        "spent nf_0 via live nullifier_checker must be rejected"
    );

    // 4. Active nullifier lease collision MUST fail closed even on a different requester/swap.
    let v = ctrl
        .verify_request(
            &SponsorRequest {
                requester_id: "req-ok".into(),
                create_swap_wire: valid_tx1.clone(),
                fund_swap_wire: valid_tx2.clone(),
                tip_tx_wire: Some(tip.clone()),
            },
            &ctx,
        )
        .unwrap();
    ctrl.reserve_lease_with_nullifiers(
        "swap-other-already-leased".into(),
        "req-ok".into(),
        ctx.state_rent_lamports,
        Some((v.fund_args.nf_0, v.fund_args.nf_1)),
        START_TS,
    )
    .unwrap();
    assert!(
        ctrl.verify_request(
            &SponsorRequest {
                requester_id: "req-other".into(),
                create_swap_wire: valid_tx1,
                fund_swap_wire: valid_tx2,
                tip_tx_wire: Some(tip),
            },
            &ctx,
        )
        .is_err(),
        "reused leased nullifier must be rejected"
    );
}

/// Track 2 T2.4 (`Carbon S3 M-4, L-2`, `Razzor SVC-02`):
/// - Slowloris partial-header sockets are terminated on deadline while `GET /health`
///   responds promptly (`< 500 ms`).
/// - `/swap/cosign` rejects replayed `cosign_seq` and out-of-window `timestamp_secs`.
/// - `execute_due_retention_closes` does NOT mark a `state_pda` closed when its
///   on-chain lamport balance remains non-zero.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn track2_t2_4_slowloris_health_cosign_replay_and_unclosed_retention_state() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let clock_api: Arc<dyn ApiClockAndTip> = env.clock.clone();
    let mut server =
        MakerHttpServer::start("127.0.0.1:0", Arc::clone(&env.daemon), clock_api).unwrap();
    let addr = server.addr;
    let base = server.base_url();

    // 1. Open Slowloris sockets sending only an incomplete header line.
    let mut slow_sockets = Vec::new();
    for _ in 0..4 {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(7))).unwrap();
        s.write_all(b"GET /announcement HTTP/1.1\r\nHost: localhost\r\n")
            .unwrap();
        slow_sockets.push(s);
    }

    // GET /health remains responsive (< 500 ms) despite active Slowloris connections.
    let t0 = std::time::Instant::now();
    let health_resp = ureq::get(&format!("{base}/health")).call().unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(health_resp.status(), 200);
    assert!(
        elapsed < Duration::from_millis(500),
        "GET /health took {elapsed:?} under Slowloris load"
    );

    // The server must drop the stalled Slowloris socket when HEADER_REQUEST_DEADLINE (5s) fires.
    let mut buf = [0u8; 256];
    let n = slow_sockets[0].read(&mut buf).unwrap_or(0);
    assert!(
        n == 0
            || String::from_utf8_lossy(&buf[..n]).contains("408")
            || String::from_utf8_lossy(&buf[..n]).contains("400"),
        "slowloris socket must be closed or rejected after header deadline"
    );
    drop(slow_sockets);

    // 2. /swap/cosign replay protection (`cosign_seq` monotonic + +-60s timestamp window).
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
        .handle_swap_init(&body, START_TS, env.clock.target_tip(), None)
        .unwrap();
    let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
    let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
    let poks = env
        .taker_client
        .prove_swap_keys(CommonRole::Alice, ffi_terms)
        .unwrap();
    env.daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init.swap_id_hex.clone(),
                session_token: init.session_token.clone(),
                taker_poks: SwapPoksWire {
                    spend_pok_hex: poks.spend_pok_hex,
                    view_pok_hex: poks.view_pok_hex,
                },
            },
            START_TS,
            env.clock.target_tip(),
        )
        .unwrap();
    let addrs = terms.addresses(&env.esc_id);
    let cancel_ix = eix::cancel_mutual(
        &EscrowDeployment::new(env.esc_id, 50, Pubkey([0x33; 32])).unwrap(),
        &terms,
        &addrs,
    );
    let msg_bytes = Message::compile_v0(
        &terms.alice_refund_auth,
        &with_budget_explicit_price(&[cancel_ix], 35_000, 100),
        &[],
        [0x44; 32],
    )
    .unwrap()
    .serialize();
    let swap_id_arr: [u8; 32] = hex::decode(&init.swap_id_hex).unwrap().try_into().unwrap();
    let alice_sk = env.taker_root.alice_refund_auth(0);
    #[allow(clippy::result_large_err)]
    let send_cosign = |ts: i64, seq: u64| {
        let pre = cosign_auth_preimage(&swap_id_arr, &msg_bytes, ts, seq);
        let sig = alice_sk.sign(&pre);
        ureq::post(&format!("{base}/swap/cosign")).send_json(json!({
            "swap_id_hex": init.swap_id_hex,
            "session_token": init.session_token,
            "kind": "cancel_mutual",
            "message_hex": hex::encode(&msg_bytes),
            "max_fee_lamports": 100_000u64,
            "conflicting_self_spend_confirmations": 20u64,
            "timestamp_secs": ts,
            "cosign_seq": seq,
            "counterparty_auth_sig_hex": hex::encode(sig.to_bytes()),
        }))
    };

    // Stale timestamp (START_TS - 120, outside +-60s) -> rejected 401.
    assert!(matches!(
        send_cosign(START_TS - 120, 1),
        Err(ureq::Error::Status(401, _))
    ));
    // First valid request with seq=1 -> passes auth gate (not 401/404).
    assert!(!matches!(
        send_cosign(START_TS, 1),
        Err(ureq::Error::Status(401, _)) | Err(ureq::Error::Status(404, _))
    ));
    // Replay with same seq=1 -> rejected 401.
    assert!(matches!(
        send_cosign(START_TS, 1),
        Err(ureq::Error::Status(401, _))
    ));
    // Strictly monotonic seq=2 -> passes auth gate (not 401/404).
    assert!(!matches!(
        send_cosign(START_TS, 2),
        Err(ureq::Error::Status(401, _)) | Err(ureq::Error::Status(404, _))
    ));

    server.stop();

    // 3. Carbon S3 L-2: unclosed on-chain state_pda MUST NOT be marked closed in RetentionSchedule.
    let (body_z, _) = build_solved_init_body(
        &env,
        "zph_to_sol",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        1,
    );
    let init_z = env
        .daemon
        .handle_swap_init(&body_z, START_TS, env.clock.target_tip(), None)
        .unwrap();
    let terms_z = SwapTerms::from_bytes(&hex::decode(&init_z.terms_hex).unwrap()).unwrap();
    let poks_z = env
        .taker_client
        .prove_swap_keys(
            CommonRole::Bob,
            parnote_ffi_common::types::CommonSwapTerms::from_core(&terms_z),
        )
        .unwrap();
    env.daemon
        .handle_swap_confirm(
            SwapConfirmRequest {
                swap_id_hex: init_z.swap_id_hex.clone(),
                session_token: init_z.session_token,
                taker_poks: SwapPoksWire {
                    spend_pok_hex: poks_z.spend_pok_hex,
                    view_pok_hex: poks_z.view_pok_hex,
                },
            },
            START_TS,
            env.clock.target_tip(),
        )
        .unwrap();
    let addrs_z = terms_z.addresses(&env.esc_id);
    let mut settled_raw = vec![0u8; 220];
    settled_raw[0] = 2;
    settled_raw[1] = 3;
    settled_raw[2] = Status::Cancelled as u8;
    settled_raw[3] = 0x02;
    settled_raw[4] = addrs_z.state_bump;
    settled_raw[5] = addrs_z.vault_bump;
    settled_raw[8..16].copy_from_slice(&(START_TS + 10).to_le_bytes());
    settled_raw[16..24].copy_from_slice(&terms_z.zeph_height_hint.to_le_bytes());
    settled_raw[24..56].copy_from_slice(terms_z.alice_refund_auth.as_bytes());
    settled_raw[56..88].copy_from_slice(terms_z.bob_claim_auth.as_bytes());
    settled_raw[168..184].copy_from_slice(&terms_z.asset_chain_tag.0);
    {
        let mut st = env.rpc.state.lock().unwrap();
        st.accounts.insert(addrs_z.state, (env.esc_id, settled_raw));
        // Simulate a dropped/unlanded close tx: broadcast succeeds, yet state_pda retains lamports.
        st.balances.insert(addrs_z.state, 4_500_000);
        st.drop_close_settled = true;
    }
    let step = env
        .daemon
        .step_active_swap(
            &init_z.swap_id_hex,
            env.wallet.clone(),
            Some(env.wallet.clone()),
            START_TS,
        )
        .unwrap();
    assert!(matches!(step.action, CommonSwapAction::Done { .. }));

    let t_after_30d = START_TS + 2_592_100;
    assert_eq!(env.daemon.due_retention_closes(t_after_30d).len(), 1);
    let res = env
        .daemon
        .execute_due_retention_closes(t_after_30d, Some([0x55; 32]));
    assert!(res.iter().all(|r| r.is_ok()));
    assert_eq!(
        env.daemon.due_retention_closes(t_after_30d).len(),
        1,
        "unclosed state_pda with non-zero lamports must remain scheduled for retry"
    );
    // Once the close tx actually lands and zeroes state_pda, retry marks it closed.
    env.rpc.state.lock().unwrap().drop_close_settled = false;
    let res2 = env
        .daemon
        .execute_due_retention_closes(t_after_30d, Some([0x55; 32]));
    assert!(res2.iter().all(|r| r.is_ok()));
    assert!(
        env.daemon.due_retention_closes(t_after_30d).is_empty(),
        "landed close tx with zeroed state_pda must be marked closed"
    );
}

// ---------------------------------------------------------------------------
// Bundled re-audit 2026-12-07: O-F1, O-F2, O-F3, O-F8, O-F11 regressions
// ---------------------------------------------------------------------------

/// A maker daemon on its own data/head directories `<tag>-d`/`<tag>-h`, so a
/// test can drop it and boot a fresh one on the same state (a restart).
fn reaudit_daemon(env: &TestEnv, tag: &str) -> MakerDaemon {
    let mut cfg = MakerConfig::dev_default(
        env._tmp.path().join(format!("{tag}-d")),
        env._tmp.path().join(format!("{tag}-h")),
        env.esc_id.to_base58(),
        50,
    );
    cfg.pow_bits = 4;
    cfg.include_oracle_memo = true;
    let d = MakerDaemon::new(
        cfg,
        &env.maker_root,
        Arc::clone(&env.maker_client),
        "MAKER_ZPH_ADDR".into(),
        env.maker_client.wallet_public_solana_address(),
        None,
        None,
        Arc::new(AtomicBool::new(false)),
    )
    .unwrap();
    d.update_reference_feed(5_000_000_000, START_TS).unwrap();
    d.update_inventory(50 * LAMPORTS_PER_SOL, 10_000_000_000_000_000);
    d
}

/// `/swap/init` + `/swap/confirm` of one `open_swap_public` swap on `d`.
fn reaudit_init_confirm(
    env: &TestEnv,
    d: &MakerDaemon,
    dir: &str,
    kidx: u32,
) -> (String, SwapTerms) {
    let now = env.clock.now_utc();
    let q = d
        .handle_quote(dir, "zephyr:ZPH", Some(LAMPORTS_PER_SOL), None, now)
        .unwrap();
    let taker_role = if dir == "sol_to_zph" {
        CommonRole::Alice
    } else {
        CommonRole::Bob
    };
    let offer = env.taker_client.new_swap_offer(taker_role).unwrap();
    let mut body = json!({
        "quote_id": q.quote_id,
        "signed_quote": q.signed_quote,
        "direction": dir,
        "asset": "zephyr:ZPH",
        "payout_amount": q.payout_amount,
        "target_amount": q.target_amount,
        "opening": "open_swap_public",
        "taker_auth_pubkey": env.taker_client.wallet_swap_auth_address(taker_role, kidx),
        "taker_offer": {
            "spend_pub_hex": offer.spend_pub_hex,
            "view_pub_hex": offer.view_pub_hex,
            "salt_hex": offer.salt_hex,
        },
        "zeph_height_hint": env.clock.target_tip(),
        "include_oracle_memo": true,
        "pow": { "nonce_hex": q.pow_challenge.nonce_hex }
    });
    let rh: [u8; 32] = Sha256::digest(to_jcs_string(&body).unwrap().as_bytes()).into();
    let mk = env.maker_root.maker_key().verifying_key().to_bytes();
    let nonce: [u8; 16] = hex::decode(&q.pow_challenge.nonce_hex)
        .unwrap()
        .try_into()
        .unwrap();
    body["pow"]["solution_hex"] = json!(hex::encode(solve_pow(
        &mk,
        &nonce,
        &rh,
        q.pow_challenge.pow_bits
    )));
    let init = d
        .handle_swap_init(&body, now, env.clock.target_tip(), None)
        .unwrap();
    let terms = SwapTerms::from_bytes(&hex::decode(&init.terms_hex).unwrap()).unwrap();
    let ffi_terms = parnote_ffi_common::types::CommonSwapTerms::from_core(&terms);
    let poks = env
        .taker_client
        .prove_swap_keys(taker_role, ffi_terms)
        .unwrap();
    d.handle_swap_confirm(
        SwapConfirmRequest {
            swap_id_hex: init.swap_id_hex.clone(),
            session_token: init.session_token,
            taker_poks: SwapPoksWire {
                spend_pok_hex: poks.spend_pok_hex,
                view_pok_hex: poks.view_pok_hex,
            },
        },
        env.clock.now_utc(),
        env.clock.target_tip(),
    )
    .unwrap();
    (init.swap_id_hex, terms)
}

fn reaudit_put_open(env: &TestEnv, terms: &SwapTerms) {
    let df = parnote_sdk_core::escrow::deployer_fee(terms.payout_amount, 50).unwrap();
    env.rpc.state.lock().unwrap().accounts.insert(
        terms.addresses(&env.esc_id).state,
        (
            env.esc_id,
            encode_escrow_full_raw(
                terms,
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
}

fn reaudit_sidecar_worker(env: &TestEnv, tag: &str, swap_id_hex: &str) -> Option<u64> {
    let p = env
        ._tmp
        .path()
        .join(format!("{tag}-d"))
        .join("swaps")
        .join(format!("{swap_id_hex}.json"));
    let v: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    v["wallet_worker_id"].as_u64()
}

/// Wraps the simulated target wallet and records, at every state-changing or
/// reconciling split call, the `wallet_worker_id` the sidecar holds ON DISK.
struct PinProbeWallet {
    inner: Arc<SimTargetWallet>,
    sidecar: std::path::PathBuf,
    seen: Mutex<Vec<(String, Option<u64>)>>,
}

impl PinProbeWallet {
    fn probe(&self, method: &str) {
        let w = std::fs::read(&self.sidecar)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v["wallet_worker_id"].as_u64());
        self.seen.lock().unwrap().push((method.into(), w));
    }
    fn calls(&self, method: &str) -> Vec<Option<u64>> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == method)
            .map(|(_, w)| *w)
            .collect()
    }
}

impl HostWalletCallback for PinProbeWallet {
    fn get_chain_tip(&self) -> CommonResult<u64> {
        self.inner.get_chain_tip()
    }
    fn is_chain_paused(&self) -> CommonResult<bool> {
        self.inner.is_chain_paused()
    }
    fn get_receive_address(&self) -> CommonResult<String> {
        self.inner.get_receive_address()
    }
    fn estimate_fee(&self, a: u64) -> CommonResult<u64> {
        self.inner.estimate_fee(a)
    }
    fn send_to_split_address(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<CommonLockReceipt> {
        self.probe("send");
        self.inner.send_to_split_address(split, asset_type, amount)
    }
    fn check_lock_output(&self, req: CommonLockCheckRequest) -> CommonResult<CommonLockVerdict> {
        self.inner.check_lock_output(req)
    }
    fn sweep_split_output(&self, req: CommonSweepRequest) -> CommonResult<CommonSweepReceipt> {
        self.inner.sweep_split_output(req)
    }
}

impl HostWalletTwoPhaseCallback for PinProbeWallet {
    fn build_split_lock(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
        amount: u64,
    ) -> CommonResult<Option<CommonBuiltLock>> {
        self.probe("build");
        self.inner.build_split_lock(split, asset_type, amount)
    }
    fn relay_lock(&self, built: CommonBuiltLock) -> CommonResult<CommonLockReceipt> {
        self.inner.relay_lock(built)
    }
    fn own_outgoing_to_split(
        &self,
        split: CommonSplitAddress,
        asset_type: String,
    ) -> CommonResult<CommonOwnOutgoing> {
        self.probe("own_outgoing");
        self.inner.own_outgoing_to_split(split, asset_type)
    }
    fn sweep_confirmed(
        &self,
        tx_hashes: Vec<String>,
        min_conf: u32,
    ) -> CommonResult<Option<String>> {
        self.inner.sweep_confirmed(tx_hashes, min_conf)
    }
    fn incoming_amounts_for_split(
        &self,
        split: CommonSplitAddress,
        view_key_hex: String,
        restore_height: u64,
    ) -> CommonResult<Vec<u64>> {
        self.inner
            .incoming_amounts_for_split(split, view_key_hex, restore_height)
    }
}

type PinLog = Arc<Mutex<Vec<(String, Option<usize>)>>>;

/// A simulated `WalletRpcPool::pre_pin_split`: honors the preferred worker
/// when `honor_preferred`, else (or without one) picks `default_worker`.
fn reaudit_pin_hook(
    log: &PinLog,
    default_worker: usize,
    honor_preferred: bool,
) -> parnote_maker::engine::SplitPrePinCallback {
    let log = Arc::clone(log);
    Arc::new(move |addr: &str, preferred: Option<usize>| {
        log.lock().unwrap().push((addr.to_string(), preferred));
        Ok(match preferred {
            Some(p) if honor_preferred => p,
            _ => default_worker,
        })
    })
}

/// Audit `O-F1`: on a multi-worker maker the split is pinned and the worker ID
/// is fsynced into the sidecar BEFORE the lock is built, and a restarted maker
/// restores that pin before any resumed swap is stepped.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn reaudit_o_f1_worker_pin_persisted_before_lock_and_restored_after_restart() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let tag = "of1";
    let d1 = reaudit_daemon(&env, tag);
    let log1: PinLog = Arc::new(Mutex::new(Vec::new()));
    d1.set_split_pre_pin(reaudit_pin_hook(&log1, 1, true));
    let (swap_id, terms) = reaudit_init_confirm(&env, &d1, "sol_to_zph", 0);
    assert_eq!(reaudit_sidecar_worker(&env, tag, &swap_id), None);
    reaudit_put_open(&env, &terms);
    let probe = Arc::new(PinProbeWallet {
        inner: Arc::clone(&env.wallet),
        sidecar: env
            ._tmp
            .path()
            .join(format!("{tag}-d/swaps/{swap_id}.json")),
        seen: Mutex::new(Vec::new()),
    });
    let step = d1
        .step_active_swap(
            &swap_id,
            probe.clone(),
            Some(probe.clone()),
            env.clock.now_utc(),
        )
        .unwrap();
    assert_eq!(step.action, CommonSwapAction::Lock);
    assert!(step.lock_tx_hash.is_some());
    // The worker ID was already durable on disk when the lock was built.
    assert_eq!(probe.calls("build"), vec![Some(1)]);
    assert_eq!(reaudit_sidecar_worker(&env, tag, &swap_id), Some(1));
    let split = log1.lock().unwrap()[0].0.clone();
    assert!(
        log1.lock()
            .unwrap()
            .iter()
            .all(|(a, p)| *a == split && p.is_none())
    );

    // Restart: the new daemon's hook would pick worker 0 by default, but the
    // persisted pin (worker 1) is restored at registration, before any step.
    drop(d1);
    let d2 = reaudit_daemon(&env, tag);
    let log2: PinLog = Arc::new(Mutex::new(Vec::new()));
    d2.set_split_pre_pin(reaudit_pin_hook(&log2, 0, true));
    assert_eq!(*log2.lock().unwrap(), vec![(split.clone(), Some(1))]);
    let builds_before = probe.calls("build").len();
    d2.step_active_swap(
        &swap_id,
        probe.clone(),
        Some(probe.clone()),
        env.clock.now_utc(),
    )
    .unwrap();
    assert_eq!(
        probe.calls("build").len(),
        builds_before,
        "never a second lock"
    );
    assert_eq!(env.wallet.locked.lock().unwrap().len(), 1);
    assert!(log2.lock().unwrap().iter().all(|(_, p)| *p == Some(1)));
}

/// Audit `O-F1`: when the persisted worker cannot be honored, no lock is built
/// or reconciled on another worker; once it is available the swap proceeds
/// on exactly that worker.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn reaudit_o_f1_persisted_worker_unavailable_fails_closed() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let tag = "of1m";
    let d1 = reaudit_daemon(&env, tag);
    let (swap_id, terms) = reaudit_init_confirm(&env, &d1, "sol_to_zph", 0);
    drop(d1);
    // The sidecar persists worker 7 (for example from before a crash).
    let p = env
        ._tmp
        .path()
        .join(format!("{tag}-d/swaps/{swap_id}.json"));
    let mut v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    v["wallet_worker_id"] = json!(7);
    std::fs::write(&p, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
    reaudit_put_open(&env, &terms);
    let probe = Arc::new(PinProbeWallet {
        inner: Arc::clone(&env.wallet),
        sidecar: p.clone(),
        seen: Mutex::new(Vec::new()),
    });

    // Worker 7 is gone: the pool would pin worker 0 instead -> refused.
    let d2 = reaudit_daemon(&env, tag);
    let log2: PinLog = Arc::new(Mutex::new(Vec::new()));
    d2.set_split_pre_pin(reaudit_pin_hook(&log2, 0, false));
    let r = d2.step_active_swap(
        &swap_id,
        probe.clone(),
        Some(probe.clone()),
        env.clock.now_utc(),
    );
    assert!(
        r.as_ref().map_or(true, |s| s.lock_tx_hash.is_none()),
        "no lock on a mismatched worker: {r:?}"
    );
    assert!(probe.calls("build").is_empty() && probe.calls("send").is_empty());
    assert!(env.wallet.locked.lock().unwrap().is_empty());
    assert_eq!(reaudit_sidecar_worker(&env, tag, &swap_id), Some(7));
    drop(d2);

    // Worker 7 is back: the pin is honored and every split call runs with it.
    let d3 = reaudit_daemon(&env, tag);
    let log3: PinLog = Arc::new(Mutex::new(Vec::new()));
    d3.set_split_pre_pin(reaudit_pin_hook(&log3, 0, true));
    for _ in 0..3 {
        let _ = d3.step_active_swap(
            &swap_id,
            probe.clone(),
            Some(probe.clone()),
            env.clock.now_utc(),
        );
    }
    assert!(log3.lock().unwrap().iter().all(|(_, p)| *p == Some(7)));
    assert!(!log3.lock().unwrap().is_empty());
}

/// Audit `O-F2`: strict `IpAddr` bucket parsing, the typed peer origin, and
/// the engine honoring a clearnet bucket regardless of
/// `trust_cloudflare_headers` while Tor never shares one griefing bucket.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn reaudit_o_f2_peer_origin_clearnet_tor_and_spoofed_bucket() {
    use parnote_maker::{
        http_api::public_peer_origin,
        pow::{PeerOrigin, parse_and_canonicalize_peer_bucket},
    };
    let _serial = serial_test();
    for spoof in [
        "v4:1.2.3.0/24",
        "v6:2001:0db8:0000:00::/56",
        "tor",
        "loopback",
        " v4:9.9.9.0/24",
    ] {
        assert!(
            parse_and_canonicalize_peer_bucket(spoof).is_err(),
            "{spoof}"
        );
    }
    assert_eq!(
        parse_and_canonicalize_peer_bucket("203.0.113.10").unwrap(),
        "v4:203.0.113.0/24"
    );
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    // Direct clearnet peer: its own socket bucket (a forged header is ignored).
    assert_eq!(
        public_peer_origin(false, ip("198.51.100.7"), false, Some("v4:9.9.9.0/24")).unwrap(),
        PeerOrigin::ClearnetBucket("v4:198.51.100.0/24".into())
    );
    // Tor listener: always Tor, whatever header arrives.
    assert_eq!(
        public_peer_origin(true, ip("127.0.0.1"), true, Some("203.0.113.9")).unwrap(),
        PeerOrigin::Tor
    );
    // Trusted proxy: strict parse; a pre-canonicalized bucket is rejected.
    assert!(public_peer_origin(false, ip("127.0.0.1"), true, Some("v4:1.2.3.0/24")).is_err());
    assert!(public_peer_origin(false, ip("127.0.0.1"), true, Some("tor")).is_err());
    assert_eq!(
        public_peer_origin(false, ip("127.0.0.1"), true, Some("203.0.113.9")).unwrap(),
        PeerOrigin::ClearnetBucket("v4:203.0.113.0/24".into())
    );
    assert_eq!(
        public_peer_origin(false, ip("127.0.0.1"), true, None).unwrap(),
        PeerOrigin::Loopback
    );
    assert_eq!(
        public_peer_origin(false, ip("::1"), false, None).unwrap(),
        PeerOrigin::Loopback
    );

    // Engine: one pending negotiation per bucket, `trust_cloudflare_headers` off.
    let env = setup_env_with(50, true, |c| {
        c.max_pending_per_bucket = 1;
        c.trust_cloudflare_headers = false;
    });
    let now = env.clock.now_utc();
    let tip = env.clock.target_tip();
    let clearnet = PeerOrigin::ClearnetBucket("v4:198.51.100.0/24".into());
    let (b0, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        0,
    );
    env.daemon
        .handle_swap_init_from(&b0, now, tip, &clearnet)
        .unwrap();
    let (b1, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        1,
    );
    let err = env
        .daemon
        .handle_swap_init_from(&b1, now, tip, &clearnet)
        .unwrap_err();
    assert_eq!(
        err.http_status_and_code().0,
        429,
        "the direct clearnet bucket is honored"
    );
    // Tor: two different takers never share a bucket (per-swap identity).
    for k in [2u32, 3] {
        let (b, _) = build_solved_init_body(
            &env,
            "sol_to_zph",
            LAMPORTS_PER_SOL,
            Some("open_swap_public"),
            true,
            k,
        );
        env.daemon
            .handle_swap_init_from(&b, now, tip, &PeerOrigin::Tor)
            .unwrap();
    }
    // A spoofed `v4:` string through the legacy raw-IP entry point is refused.
    let (b4, _) = build_solved_init_body(
        &env,
        "sol_to_zph",
        LAMPORTS_PER_SOL,
        Some("open_swap_public"),
        true,
        4,
    );
    let err = env
        .daemon
        .handle_swap_init(&b4, now, tip, Some("v4:10.0.0.0/24"))
        .unwrap_err();
    assert_eq!(err.http_status_and_code().0, 400);
}

/// Audit `O-F3`: a `ZphToSol` swap's SOL outflow stays reserved until the
/// escrow is observed funded ON CHAIN (never on the bare broadcast), and a
/// restarted maker latches again from the chain instead of reserving the
/// already-spent outflow forever.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn reaudit_o_f3_sol_lock_latches_on_funded_escrow_and_after_restart() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let tag = "of3";
    let d1 = reaudit_daemon(&env, tag);
    let (swap_id, terms) = reaudit_init_confirm(&env, &d1, "zph_to_sol", 0);
    let now = env.clock.now_utc();
    let reserved = d1.sol_reserved_lamports(now);
    assert!(reserved > 0, "unreflected outflow is reserved");
    // Remove whatever an opening broadcast lands, so the escrow is never
    // observed funded (a dropped transaction).
    let state = terms.addresses(&env.esc_id).state;
    let step = d1
        .step_active_swap(&swap_id, env.wallet.clone(), Some(env.wallet.clone()), now)
        .unwrap();
    assert!(
        step.tx_signature_b58.is_some(),
        "maker broadcast its opening: {step:?}"
    );
    env.rpc.state.lock().unwrap().accounts.remove(&state);
    for _ in 0..3 {
        d1.update_sol_inventory(50 * LAMPORTS_PER_SOL);
    }
    assert_eq!(
        d1.sol_reserved_lamports(now),
        reserved,
        "a broadcast alone never releases the reservation"
    );
    // The escrow is funded on chain: the next step latches, and two SOL
    // balance refreshes later the outflow counts as reflected.
    reaudit_put_open(&env, &terms);
    d1.step_active_swap(&swap_id, env.wallet.clone(), Some(env.wallet.clone()), now)
        .unwrap();
    d1.update_sol_inventory(50 * LAMPORTS_PER_SOL);
    assert_eq!(d1.sol_reserved_lamports(now), reserved);
    d1.update_sol_inventory(50 * LAMPORTS_PER_SOL);
    assert_eq!(d1.sol_reserved_lamports(now), 0);

    // Restart: the latch is re-derived from the funded escrow on chain.
    drop(d1);
    let d2 = reaudit_daemon(&env, tag);
    assert_eq!(d2.sol_reserved_lamports(now), reserved);
    d2.step_active_swap(&swap_id, env.wallet.clone(), Some(env.wallet.clone()), now)
        .unwrap();
    d2.update_sol_inventory(50 * LAMPORTS_PER_SOL);
    d2.update_sol_inventory(50 * LAMPORTS_PER_SOL);
    assert_eq!(
        d2.sol_reserved_lamports(now),
        0,
        "no permanent double deduction after a restart"
    );
}

/// Audit `O-F8`: a failing pending recovery is retried past
/// `MAX_RECOVERY_RETRIES` (20) with a capped backoff, and recovers as soon as
/// the fault clears.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn reaudit_o_f8_pending_recovery_never_parks() {
    let _serial = serial_test();
    let env = setup_env(50, true);
    let tag = "of8";
    let d1 = reaudit_daemon(&env, tag);
    let (swap_id, _terms) = reaudit_init_confirm(&env, &d1, "sol_to_zph", 0);
    let (wal_path, _head) = d1.swap_wal_paths(&swap_id).unwrap();
    drop(d1);
    let wal = std::fs::read(&wal_path).unwrap();
    std::fs::remove_file(&wal_path).unwrap();
    std::fs::create_dir(&wal_path).unwrap(); // an unreadable WAL
    let d2 = reaudit_daemon(&env, tag);
    assert_eq!(d2.pending_recovery_count(), 1);
    let mut now = env.clock.now_utc();
    for _ in 0..30 {
        now += 61;
        assert_eq!(d2.retry_pending_recoveries(now), 0);
    }
    assert_eq!(d2.pending_recovery_count(), 1);
    let max_attempts = d2
        .alerts()
        .iter()
        .filter_map(|a| match a {
            OperatorAlert::RecoveryRetryQueued {
                swap_id_hex,
                attempts,
                ..
            } if *swap_id_hex == swap_id => Some(*attempts),
            _ => None,
        })
        .max()
        .unwrap();
    assert!(
        max_attempts > 25,
        "retries continue past the threshold: {max_attempts}"
    );
    // The fault clears: the very next due retry recovers the swap.
    std::fs::remove_dir(&wal_path).unwrap();
    std::fs::write(&wal_path, &wal).unwrap();
    now += 61;
    assert_eq!(d2.retry_pending_recoveries(now), 1);
    assert_eq!(d2.pending_recovery_count(), 0);
}

/// v2.3 clock-halt hardening: firm quotes and negotiated SwapTerms enforce the
/// direction-aware policy `t2` floors (72 h Maker=Alice for `zph_to_sol`, 7 d
/// Taker=Alice for `sol_to_zph`), never falling back to the bare 24 h floor.
#[test]
#[cfg_attr(
    not(feature = "devnet"),
    ignore = "needs CommonClient::new_devnet (devnet feature)"
)]
fn v23_quote_and_terms_enforce_direction_aware_t2_policy() {
    use parnote_sdk_core::consts::{
        MIN_REFUND_WINDOW, POLICY_T2_MAKER_ALICE_S, POLICY_T2_TAKER_ALICE_S,
    };
    let _serial = serial_test();
    let env = setup_env(50, true);
    let d = reaudit_daemon(&env, "v23-t2-policy");
    let now = env.clock.now_utc();

    let q_taker_alice = d
        .handle_quote(
            "sol_to_zph",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            now,
        )
        .unwrap();
    assert!(
        q_taker_alice.t2_offset_s >= POLICY_T2_TAKER_ALICE_S,
        "sol_to_zph (Taker=Alice) quote t2_offset_s {} must be >= 7 d ({})",
        q_taker_alice.t2_offset_s,
        POLICY_T2_TAKER_ALICE_S
    );

    let q_maker_alice = d
        .handle_quote(
            "zph_to_sol",
            "zephyr:ZPH",
            Some(LAMPORTS_PER_SOL),
            None,
            now,
        )
        .unwrap();
    assert!(
        q_maker_alice.t2_offset_s >= POLICY_T2_MAKER_ALICE_S,
        "zph_to_sol (Maker=Alice) quote t2_offset_s {} must be >= 72 h ({})",
        q_maker_alice.t2_offset_s,
        POLICY_T2_MAKER_ALICE_S
    );
    assert!(
        q_taker_alice.t2_offset_s > q_maker_alice.t2_offset_s,
        "Taker=Alice t2 ({}) must exceed Maker=Alice t2 ({})",
        q_taker_alice.t2_offset_s,
        q_maker_alice.t2_offset_s
    );

    let (_, terms_taker_alice) = reaudit_init_confirm(&env, &d, "sol_to_zph", 0);
    assert!(terms_taker_alice.t2 >= now + POLICY_T2_TAKER_ALICE_S);
    assert!(
        terms_taker_alice.t2
            >= terms_taker_alice.t_ready_deadline
                + terms_taker_alice.claim_window as i64
                + MIN_REFUND_WINDOW
    );

    let (_, terms_maker_alice) = reaudit_init_confirm(&env, &d, "zph_to_sol", 1);
    assert!(terms_maker_alice.t2 >= now + POLICY_T2_MAKER_ALICE_S);
    assert!(
        terms_maker_alice.t2
            >= terms_maker_alice.t_ready_deadline
                + terms_maker_alice.claim_window as i64
                + MIN_REFUND_WINDOW
    );

    // Direction-aware claim window (`ESCROW_ED25519.md` Section 5.1): 2 h when the
    // maker is Alice (`zph_to_sol`), 30 min when the taker is Alice (`sol_to_zph`),
    // identical in the quote and in the negotiated terms.
    use parnote_sdk_core::consts::{
        POLICY_CLAIM_WINDOW_MAKER_ALICE_S, POLICY_CLAIM_WINDOW_TAKER_ALICE_S,
        SDK_CLAIM_WINDOW_FLOOR,
    };
    assert_eq!(POLICY_CLAIM_WINDOW_MAKER_ALICE_S, 7_200);
    assert_eq!(POLICY_CLAIM_WINDOW_TAKER_ALICE_S, SDK_CLAIM_WINDOW_FLOOR);
    assert_eq!(
        q_maker_alice.claim_window_s,
        POLICY_CLAIM_WINDOW_MAKER_ALICE_S
    );
    assert_eq!(
        q_taker_alice.claim_window_s,
        POLICY_CLAIM_WINDOW_TAKER_ALICE_S
    );
    assert_eq!(
        terms_maker_alice.claim_window,
        POLICY_CLAIM_WINDOW_MAKER_ALICE_S
    );
    assert_eq!(
        terms_taker_alice.claim_window,
        POLICY_CLAIM_WINDOW_TAKER_ALICE_S
    );
}
