// SPDX-License-Identifier: AGPL-3.0-or-later
//! Strict atomic sponsorship engine (`NEW-3`, `MK-07`, `spec/MAKER_API.md`
//! Section 7.2).
//!
//! Off-chain verifies every Groth16, root-history, nullifier, fee-binding,
//! vault-recipient, `adapter_data_hash`, `public_out >= vault_required`, and
//! live-rent invariant BEFORE submitting ONLY via an atomic path (single Tx v1
//! or Jito bundle with tip strictly in a separate bundle tx). Fails closed with
//! `503 SPONSOR_UNAVAILABLE` if no atomic path exists; NEVER falls back to
//! non-atomic sequential submission.

use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ark_bn254::{Bn254, Fr};
use ark_groth16::{Groth16, PreparedVerifyingKey, VerifyingKey, prepare_verifying_key};
use ark_serialize::CanonicalDeserialize;
use ed25519_dalek::SigningKey;
use parnote_sdk_core::{
    consts::{FLAG_BIND_FEE_RECIPIENT, FLAG_HAS_ADAPTER_DATA_HASH},
    crypto::bn254::{fr_from_be, pack_amounts},
    escrow::{
        SwapTerms, deployer_fee,
        ix::{EscrowDeployment, EscrowIxKind, frozen_alt_addresses},
    },
    pool::{
        ExtInputs, PoolAccounts, TransactArgs, ext_hash, nullifier_pda, pool_state_pda,
        pool_vault_pda,
    },
    prover::{N_PUBLIC, ProverKey, encoding::proof_from_128},
    solana::{
        build::{TxParams, unsigned},
        message::{AccountMeta, Instruction, Message, Transaction},
        pubkey::{
            Pubkey,
            well_known::{SYSTEM_PROGRAM, compute_budget, spl_memo_v2},
        },
    },
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::error::{HttpErrorCode, MakerError, Result};

/// Maximum compute units tolerated on a sponsored `create_swap` tx.
pub const MAX_SPONSOR_CREATE_CU: u32 = 100_000;
/// Maximum compute units tolerated on a sponsored `fund_swap_from_pool` tx.
pub const MAX_SPONSOR_FUND_CU: u32 = 400_000;
/// Maximum priority fee per sponsored tx (lamports) before rejecting drain attempts.
pub const MAX_SPONSOR_TX_PRIO_FEE_LAMPORTS: u64 = 10_000_000;
/// Default sponsor rent lease timeout (`120 s`, exceeding Solana's ~60-90 s blockhash lifetime, `SVC-D-02`).
pub const SPONSOR_LEASE_TTL_S: i64 = 120;
/// Nullifier anti-burn lease TTL (`180 s`, `SVC-D-02`).
pub const SPONSOR_NULLIFIER_LEASE_TTL_S: i64 = 180;
/// Maximum concurrent active sponsor leases per peer bucket (`SVC-D-01`).
pub const MAX_ACTIVE_LEASES_PER_REQUESTER: usize = 2;

/// Cryptographic Groth16 verifier bound to the pinned `parnote-pool` verifying key.
pub trait Groth16ProofVerifier: Send + Sync {
    fn verify_128(&self, proof: &[u8; 128], publics: &[[u8; 32]; N_PUBLIC]) -> Result<bool>;
}

/// Real BN254 Groth16 verifier backed by `ark-groth16` (`M2-P0-02`).
pub struct ArkGroth16Verifier {
    pvk: PreparedVerifyingKey<Bn254>,
}

impl core::fmt::Debug for ArkGroth16Verifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ArkGroth16Verifier").finish()
    }
}

impl ArkGroth16Verifier {
    pub fn from_verifying_key(vk: &VerifyingKey<Bn254>) -> Self {
        Self {
            pvk: prepare_verifying_key(vk),
        }
    }

    pub fn from_prover_key(pk: &ProverKey) -> Self {
        Self::from_verifying_key(&pk.pk.vk)
    }

    pub fn from_pinned_pk_bytes(pk_bytes: &[u8], pin_sha256: &[u8; 32]) -> Result<Self> {
        let pk = ProverKey::from_bytes_pinned(pk_bytes, pin_sha256)?;
        Ok(Self::from_prover_key(&pk))
    }

    /// Loads a compressed BN254 Groth16 `VerifyingKey` directly from raw bytes (`R2-M2-P1-02`).
    pub fn from_vk_bytes(vk_bytes: &[u8]) -> Result<Self> {
        let vk = VerifyingKey::<Bn254>::deserialize_compressed(vk_bytes).map_err(|e| {
            MakerError::Config(format!("deserialize pool Groth16 verifying key: {e}"))
        })?;
        Ok(Self::from_verifying_key(&vk))
    }
}

impl Groth16ProofVerifier for ArkGroth16Verifier {
    fn verify_128(&self, proof: &[u8; 128], publics: &[[u8; 32]; N_PUBLIC]) -> Result<bool> {
        let p = proof_from_128(proof).map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("malformed Groth16 proof encoding: {e}"),
            )
        })?;
        let ins = publics
            .iter()
            .map(fr_from_be)
            .collect::<parnote_sdk_core::Result<Vec<Fr>>>()
            .map_err(|e| {
                MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    format!("non-canonical Groth16 public input: {e}"),
                )
            })?;
        Groth16::<Bn254>::verify_proof(&self.pvk, &p, &ins).map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("Groth16 pairing error: {e}"),
            )
        })
    }
}

/// Live chain facts needed to verify a `NEW-3` sponsorship request off-chain.
#[derive(Clone, Debug)]
pub struct SponsorChainContext {
    pub pool_program_id: Pubkey,
    pub root_history: Pubkey,
    /// Optional pinned frozen global ALT pubkey allowed in v0 `fund_swap_from_pool`.
    pub frozen_alt_key: Option<Pubkey>,
    pub state_rent_lamports: u64,
    pub rent_min_0_lamports: u64,
    pub gas_and_tip_lamports: u64,
    pub known_roots: Vec<[u8; 32]>,
    pub spent_nullifiers: Vec<[u8; 32]>,
    /// Optional cached valid recent blockhashes; when non-empty, `tx1`/`tx2`
    /// `recent_blockhash` MUST appear in this set (`SVC-D-02`).
    pub recent_blockhashes: Vec<[u8; 32]>,
}

/// Wire sponsorship request decoded strictly from signed/unsigned Solana tx bytes
/// (`M2-P0-02`: ZERO caller-asserted `groth16_proof_valid` booleans or side fields!).
#[derive(Clone, Debug)]
pub struct SponsorRequest {
    pub requester_id: String,
    pub create_swap_wire: Vec<u8>,
    pub fund_swap_wire: Vec<u8>,
    pub tip_tx_wire: Option<Vec<u8>>,
}

/// Parsed, cryptographically verified sponsorship facts extracted strictly from
/// `create_swap_wire` and `fund_swap_wire`.
#[derive(Clone, Debug)]
pub struct VerifiedSponsorBundle {
    pub swap_id_hex: String,
    pub terms: SwapTerms,
    pub fund_args: TransactArgs,
    pub rent_advance_lamports: u64,
    pub tip_lamports: u64,
}

/// Atomic submission mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AtomicSubmissionMode {
    /// Single Solana Tx v1 containing both `create_swap` and `fund_swap_from_pool`.
    SingleTxV1,
    /// Jito atomic bundle: `[create_swap_tx, fund_swap_from_pool_tx, tip_tx]`.
    /// Note: tip MUST live in its own separate bundle tx, never inside `set_ready`/`claim`.
    JitoBundle { tip_lamports: u64 },
}

/// Result of an atomic sponsored submission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SponsorSubmission {
    pub mode: AtomicSubmissionMode,
    pub bundle_or_tx_id: String,
    pub rent_advanced_lamports: u64,
}

/// Trait abstracting atomic bundle / Tx v1 submission so tests can simulate
/// Tx v1 acceptance, Jito bundle submission, and `503 SPONSOR_UNAVAILABLE`
/// fail-closed unavailability without non-atomic fallback.
pub trait AtomicBundleSubmitter: Send + Sync {
    fn submit_atomic(
        &self,
        create_swap_wire: &[u8],
        fund_swap_wire: &[u8],
        tip_tx_wire: Option<&[u8]>,
    ) -> Result<SponsorSubmission>;
}

/// Fail-closed submitter used when neither Tx v1 nor a Jito bundle engine is
/// available: ALWAYS returns `503 SPONSOR_UNAVAILABLE` (zero non-atomic fallback).
#[derive(Debug, Default)]
pub struct UnavailableSponsorSubmitter;

impl AtomicBundleSubmitter for UnavailableSponsorSubmitter {
    fn submit_atomic(&self, _: &[u8], _: &[u8], _: Option<&[u8]>) -> Result<SponsorSubmission> {
        Err(MakerError::http(
            HttpErrorCode::SponsorUnavailable,
            "no atomic Tx v1 or Jito bundle sponsorship path available; refusing non-atomic fallback",
        ))
    }
}

/// Real HTTP Jito Block Engine atomic bundle submitter (`sendBundle` JSON-RPC)
/// submitting `[create_swap_tx, fund_swap_tx, tip_tx]` strictly atomically
/// over a single persistent `ureq::Agent` (`Fable S3 L5`).
#[derive(Clone, Debug)]
pub struct HttpJitoBundleSubmitter {
    pub endpoint_url: String,
    pub timeout: Duration,
    pub state_rent_lamports: u64,
    pub tip_lamports: u64,
    agent: ureq::Agent,
}

impl HttpJitoBundleSubmitter {
    pub fn new(
        endpoint_url: String,
        timeout: Duration,
        state_rent_lamports: u64,
        tip_lamports: u64,
    ) -> Self {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout_connect(timeout)
            .timeout_read(timeout)
            .timeout_write(timeout)
            .timeout(timeout)
            .build();
        Self {
            endpoint_url,
            timeout,
            state_rent_lamports,
            tip_lamports,
            agent,
        }
    }
}

impl AtomicBundleSubmitter for HttpJitoBundleSubmitter {
    fn submit_atomic(
        &self,
        create_swap_wire: &[u8],
        fund_swap_wire: &[u8],
        tip_tx_wire: Option<&[u8]>,
    ) -> Result<SponsorSubmission> {
        let Some(tip_wire) = tip_tx_wire else {
            return Err(MakerError::http(
                HttpErrorCode::SponsorUnavailable,
                "Jito bundle sponsorship requires a separate tip transaction",
            ));
        };
        let txs = vec![
            bs58::encode(create_swap_wire).into_string(),
            bs58::encode(fund_swap_wire).into_string(),
            bs58::encode(tip_wire).into_string(),
        ];
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "sendBundle",
            "params": [txs],
        });
        let resp: serde_json::Value = self
            .agent
            .post(&self.endpoint_url)
            .send_json(body)
            .map_err(|_| {
                MakerError::http(
                    HttpErrorCode::SponsorUnavailable,
                    "atomic Jito bundle engine unavailable",
                )
            })?
            .into_json()
            .map_err(|_| {
                MakerError::http(
                    HttpErrorCode::SponsorUnavailable,
                    "invalid Jito bundle response",
                )
            })?;
        if resp.get("error").is_some() {
            return Err(MakerError::http(
                HttpErrorCode::SponsorUnavailable,
                "Jito bundle engine rejected atomic bundle",
            ));
        }
        let bundle_id = resp
            .get("result")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                MakerError::http(
                    HttpErrorCode::SponsorUnavailable,
                    "Jito bundle engine omitted bundle id",
                )
            })?
            .to_string();
        Ok(SponsorSubmission {
            mode: AtomicSubmissionMode::JitoBundle {
                tip_lamports: self.tip_lamports,
            },
            bundle_or_tx_id: bundle_id,
            rent_advanced_lamports: self.state_rent_lamports,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SponsoredRentLease {
    pub swap_id_hex: String,
    pub requester_id: String,
    pub rent_lamports: u64,
    pub created_at_utc: i64,
    pub expires_at_utc: i64,
    /// Input nullifiers locked by this lease (`SVC-D-02`).
    #[serde(default)]
    pub nf_0_hex: String,
    #[serde(default)]
    pub nf_1_hex: String,
}

/// Optional live on-chain nullifier spentness checker (`nf -> Ok(true)` iff spent).
pub type NullifierSpentChecker = Arc<dyn Fn(&[u8; 32]) -> Result<bool> + Send + Sync>;

/// Detached immutable snapshot of `SponsorController` settings allowing Groth16
/// verification, co-signing, and blocking bundle submission OUTSIDE the global
/// `MakerState` mutex (`R2-M2-P1-02`, `R2-M2-P2-03`).
#[derive(Clone)]
pub struct DetachedSponsorVerifier {
    pub maker_fee_payer: Pubkey,
    pub self_fee_recipient: Pubkey,
    pub deployment: EscrowDeployment,
    pub max_global_rent_lamports: u64,
    pub max_per_requester_rent_lamports: u64,
    pub outstanding_global_rent: u64,
    pub outstanding_for_requester: u64,
    pub active_leases_for_requester: usize,
    pub leased_swaps: std::collections::BTreeSet<String>,
    pub leased_nullifiers: BTreeMap<[u8; 32], i64>,
    pub verifier: Option<Arc<dyn Groth16ProofVerifier>>,
    pub nullifier_checker: Option<NullifierSpentChecker>,
    pub jito_tip_pubkey: Option<Pubkey>,
    pub jito_tip_lamports: u64,
}

impl DetachedSponsorVerifier {
    pub fn verify_request(
        &self,
        req: &SponsorRequest,
        ctx: &SponsorChainContext,
    ) -> Result<VerifiedSponsorBundle> {
        let mut temp = SponsorController::new(
            self.maker_fee_payer,
            self.self_fee_recipient,
            self.deployment,
            self.max_global_rent_lamports,
            self.max_per_requester_rent_lamports,
            self.verifier.clone(),
        );
        temp.outstanding_global_rent = self.outstanding_global_rent;
        if self.outstanding_for_requester > 0 {
            temp.outstanding_per_requester
                .insert(req.requester_id.clone(), self.outstanding_for_requester);
        }
        for swap_id in &self.leased_swaps {
            temp.leases.insert(
                swap_id.clone(),
                SponsoredRentLease {
                    swap_id_hex: swap_id.clone(),
                    requester_id: String::new(),
                    rent_lamports: 0,
                    created_at_utc: 0,
                    expires_at_utc: i64::MAX,
                    nf_0_hex: String::new(),
                    nf_1_hex: String::new(),
                },
            );
        }
        for i in 0..self.active_leases_for_requester {
            temp.leases.insert(
                format!("__req_count_{i}"),
                SponsoredRentLease {
                    swap_id_hex: format!("__req_count_{i}"),
                    requester_id: req.requester_id.clone(),
                    rent_lamports: 0,
                    created_at_utc: 0,
                    expires_at_utc: i64::MAX,
                    nf_0_hex: String::new(),
                    nf_1_hex: String::new(),
                },
            );
        }
        temp.leased_nullifiers = self.leased_nullifiers.clone();
        temp.nullifier_checker = self.nullifier_checker.clone();
        temp.jito_tip_pubkey = self.jito_tip_pubkey;
        temp.jito_tip_lamports = self.jito_tip_lamports;
        temp.verify_request(req, ctx)
    }
}

/// Signed atomic bundle payload `(tx1_create_swap, tx2_fund_swap, optional_tip_tx)`.
pub type SignedAtomicBundle = (Vec<u8>, Vec<u8>, Option<Vec<u8>>);

/// Co-signs `create_swap_wire` and `fund_swap_wire` with `maker_fee_payer_sk`
/// (`R2-M2-P1-02`) and builds + signs an internal Jito `tip_tx` to the pinned
/// `jito_tip_pubkey` (NEVER signing arbitrary caller-supplied `tip_tx_wire`!).
pub fn cosign_and_build_atomic_bundle(
    maker_fee_payer_sk: &SigningKey,
    req: &SponsorRequest,
    jito_tip_pubkey: Option<Pubkey>,
    jito_tip_lamports: u64,
) -> Result<SignedAtomicBundle> {
    let maker_pk = Pubkey(maker_fee_payer_sk.verifying_key().to_bytes());
    let mut tx1 = Transaction::decode(&req.create_swap_wire).map_err(|e| {
        MakerError::http(
            HttpErrorCode::InvalidRequest,
            format!("decode create_swap_wire for cosign: {e}"),
        )
    })?;
    let mut tx2 = Transaction::decode(&req.fund_swap_wire).map_err(|e| {
        MakerError::http(
            HttpErrorCode::InvalidRequest,
            format!("decode fund_swap_wire for cosign: {e}"),
        )
    })?;
    tx1.sign(&[maker_fee_payer_sk])?;
    tx2.sign(&[maker_fee_payer_sk])?;
    let signed_tx1 = tx1.serialize();
    let signed_tx2 = tx2.serialize();

    // R2-M2-P1-02: Build and sign Jito tip_tx INTERNALLY to the pinned Jito tip pubkey!
    // NEVER sign caller-supplied tip_tx_wire transfers!
    let signed_tip = if let Some(tip_dest) = jito_tip_pubkey {
        if jito_tip_lamports == 0 {
            return Err(MakerError::http(
                HttpErrorCode::SponsorUnavailable,
                "jito_tip_lamports must be > 0 when jito_tip_pubkey is configured",
            ));
        }
        let mut data = Vec::with_capacity(12);
        data.extend_from_slice(&2u32.to_le_bytes()); // SystemProgram::Transfer
        data.extend_from_slice(&jito_tip_lamports.to_le_bytes());
        let ix = Instruction {
            program_id: SYSTEM_PROGRAM,
            accounts: vec![
                AccountMeta::writable(maker_pk, true),
                AccountMeta::writable(tip_dest, false),
            ],
            data,
        };
        let mut tip_tx = unsigned(
            &[ix],
            &TxParams {
                fee_payer: maker_pk,
                recent_blockhash: tx1.message.recent_blockhash,
                cu_limit: 50_000,
                unit_price: 0,
                tables: Vec::new(),
            },
        )?;
        tip_tx.sign(&[maker_fee_payer_sk])?;
        Some(tip_tx.serialize())
    } else {
        // NEVER sign caller-supplied tip_tx_wire; reject any unsigned maker-signed tip_tx_wire!
        if let Some(ref tip_wire) = req.tip_tx_wire {
            let tx_tip = Transaction::decode(tip_wire).map_err(|e| {
                MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    format!("malformed tip_tx_wire: {e}"),
                )
            })?;
            if tx_tip.message.signers().contains(&maker_pk) {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "maker refuses to sign caller-supplied tip_tx_wire; configure jito_tip_pubkey",
                ));
            }
        }
        req.tip_tx_wire.clone()
    };

    Ok((signed_tx1, signed_tx2, signed_tip))
}

/// Tracks global & per-requester outstanding sponsored rent (persisted
/// atomically on disk) and enforces ALL `NEW-3` wire-decoded + cryptographic
/// Groth16 verification gates (`M2-P0-02`, `R2-M2-P1-02`).
pub struct SponsorController {
    pub maker_fee_payer: Pubkey,
    pub self_fee_recipient: Pubkey,
    pub deployment: EscrowDeployment,
    pub max_global_rent_lamports: u64,
    pub max_per_requester_rent_lamports: u64,
    pub outstanding_global_rent: u64,
    pub outstanding_per_requester: BTreeMap<String, u64>,
    leases: BTreeMap<String, SponsoredRentLease>,
    /// Nullifiers locked by in-flight or recently broadcast sponsor bundles (`SVC-D-02`).
    leased_nullifiers: BTreeMap<[u8; 32], i64>,
    leases_path: Option<PathBuf>,
    verifier: Option<Arc<dyn Groth16ProofVerifier>>,
    nullifier_checker: Option<NullifierSpentChecker>,
    pub jito_tip_pubkey: Option<Pubkey>,
    pub jito_tip_lamports: u64,
    corrupt_recovery_notice: Option<(String, String)>,
}

impl core::fmt::Debug for SponsorController {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SponsorController")
            .field("maker_fee_payer", &self.maker_fee_payer)
            .field("self_fee_recipient", &self.self_fee_recipient)
            .field("outstanding_global_rent", &self.outstanding_global_rent)
            .field("leases_count", &self.leases.len())
            .finish()
    }
}

impl SponsorController {
    pub fn new(
        maker_fee_payer: Pubkey,
        self_fee_recipient: Pubkey,
        deployment: EscrowDeployment,
        max_global_rent_lamports: u64,
        max_per_requester_rent_lamports: u64,
        verifier: Option<Arc<dyn Groth16ProofVerifier>>,
    ) -> Self {
        SponsorController {
            maker_fee_payer,
            self_fee_recipient,
            deployment,
            max_global_rent_lamports,
            max_per_requester_rent_lamports,
            outstanding_global_rent: 0,
            outstanding_per_requester: BTreeMap::new(),
            leases: BTreeMap::new(),
            leased_nullifiers: BTreeMap::new(),
            leases_path: None,
            verifier,
            nullifier_checker: None,
            jito_tip_pubkey: None,
            jito_tip_lamports: 10_000,
            corrupt_recovery_notice: None,
        }
    }

    pub fn set_verifier(&mut self, verifier: Arc<dyn Groth16ProofVerifier>) {
        self.verifier = Some(verifier);
    }

    pub fn set_nullifier_checker(&mut self, checker: NullifierSpentChecker) {
        self.nullifier_checker = Some(checker);
    }

    pub fn set_jito_tip_config(&mut self, tip_pubkey: Option<Pubkey>, tip_lamports: u64) {
        self.jito_tip_pubkey = tip_pubkey;
        self.jito_tip_lamports = tip_lamports;
    }

    pub fn take_corrupt_recovery_notice(&mut self) -> Option<(String, String)> {
        self.corrupt_recovery_notice.take()
    }

    /// Produces a detached verification snapshot so Groth16 verification and
    /// blocking HTTP bundle submission run completely OUTSIDE `MakerState`'s mutex
    /// (`R2-M2-P1-02`, `R2-M2-P2-03`).
    pub fn detached_verifier_for(&self, requester_id: &str) -> DetachedSponsorVerifier {
        let active_leases_for_requester = self
            .leases
            .values()
            .filter(|l| l.requester_id == requester_id)
            .count();
        DetachedSponsorVerifier {
            maker_fee_payer: self.maker_fee_payer,
            self_fee_recipient: self.self_fee_recipient,
            deployment: self.deployment,
            max_global_rent_lamports: self.max_global_rent_lamports,
            max_per_requester_rent_lamports: self.max_per_requester_rent_lamports,
            outstanding_global_rent: self.outstanding_global_rent,
            outstanding_for_requester: self
                .outstanding_per_requester
                .get(requester_id)
                .copied()
                .unwrap_or(0),
            active_leases_for_requester,
            leased_swaps: self.leases.keys().cloned().collect(),
            leased_nullifiers: self.leased_nullifiers.clone(),
            verifier: self.verifier.clone(),
            nullifier_checker: self.nullifier_checker.clone(),
            jito_tip_pubkey: self.jito_tip_pubkey,
            jito_tip_lamports: self.jito_tip_lamports,
        }
    }

    pub fn has_active_lease(&self, swap_id_hex: &str) -> bool {
        self.leases.contains_key(swap_id_hex)
    }

    /// Atomically reserves a rent lease after cap re-check (prior to submitting
    /// outside the mutex), returning an error if concurrent reservations hit caps.
    pub fn reserve_lease(
        &mut self,
        swap_id_hex: String,
        requester_id: String,
        rent_lamports: u64,
        now_utc: i64,
    ) -> Result<()> {
        self.reserve_lease_with_nullifiers(
            swap_id_hex,
            requester_id,
            rent_lamports,
            None,
            now_utc,
        )
    }

    /// Atomically reserves a rent lease and optional input nullifiers (`nf_0`, `nf_1`)
    /// so duplicate swaps cannot burn Maker's `tx1` fee (`SVC-D-01`, `SVC-D-02`, `SVC-D-05`).
    pub fn reserve_lease_with_nullifiers(
        &mut self,
        swap_id_hex: String,
        requester_id: String,
        rent_lamports: u64,
        nullifiers: Option<([u8; 32], [u8; 32])>,
        now_utc: i64,
    ) -> Result<()> {
        self.prune_expired_leases(now_utc);
        if self.leases.contains_key(&swap_id_hex) {
            return Err(MakerError::http(
                HttpErrorCode::Conflict,
                "swap sponsorship already in progress or leased",
            ));
        }
        if let Some((nf0, nf1)) = nullifiers
            && (self.leased_nullifiers.contains_key(&nf0)
                || self.leased_nullifiers.contains_key(&nf1))
        {
            return Err(MakerError::http(
                HttpErrorCode::Conflict,
                "input nullifier already leased by an active sponsorship",
            ));
        }
        let active_for_req = self
            .leases
            .values()
            .filter(|l| l.requester_id == requester_id)
            .count();
        if active_for_req >= MAX_ACTIVE_LEASES_PER_REQUESTER {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "per-requester active sponsor lease cap exceeded",
            ));
        }
        if self.outstanding_global_rent.saturating_add(rent_lamports)
            > self.max_global_rent_lamports
        {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "global sponsored rent cap exceeded",
            ));
        }
        let per_req = self
            .outstanding_per_requester
            .get(&requester_id)
            .copied()
            .unwrap_or(0);
        if per_req.saturating_add(rent_lamports) > self.max_per_requester_rent_lamports {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "per-requester sponsored rent cap exceeded",
            ));
        }
        let (nf_0_hex, nf_1_hex) = match nullifiers {
            Some((nf0, nf1)) => {
                let nf_exp = now_utc.saturating_add(SPONSOR_NULLIFIER_LEASE_TTL_S);
                self.leased_nullifiers.insert(nf0, nf_exp);
                self.leased_nullifiers.insert(nf1, nf_exp);
                (hex::encode(nf0), hex::encode(nf1))
            }
            None => (String::new(), String::new()),
        };
        self.leases.insert(
            swap_id_hex.clone(),
            SponsoredRentLease {
                swap_id_hex,
                requester_id,
                rent_lamports,
                created_at_utc: now_utc,
                expires_at_utc: now_utc.saturating_add(SPONSOR_LEASE_TTL_S),
                nf_0_hex,
                nf_1_hex,
            },
        );
        self.recompute_outstanding();
        self.persist_leases()?;
        Ok(())
    }

    /// Attaches an atomic on-disk lease persistence file (`<dir>/sponsor_leases.json`)
    /// and restores any live leases across daemon restarts. Corrupt files are
    /// moved aside (`*.corrupt.<ts>`) so boot recovery NEVER fails (`R2-M2-P2-06`).
    pub fn enable_persistence(&mut self, dir: &Path) -> Result<()> {
        let mut db = fs::DirBuilder::new();
        db.recursive(true).mode(0o700);
        db.create(dir)
            .map_err(|e| MakerError::Io(format!("create sponsor dir {}: {e}", dir.display())))?;
        let path = dir.join("sponsor_leases.json");
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| MakerError::Io(format!("read {}: {e}", path.display())))?;
            match serde_json::from_str::<BTreeMap<String, SponsoredRentLease>>(&raw) {
                Ok(loaded) => {
                    self.leases = loaded;
                    self.recompute_outstanding();
                }
                Err(e) => {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let backup = path.with_extension(format!("json.corrupt.{ts}"));
                    let _ = fs::rename(&path, &backup);
                    eprintln!(
                        "CRITICAL: corrupt sponsor leases {} moved to {}: {e}",
                        path.display(),
                        backup.display()
                    );
                    self.corrupt_recovery_notice =
                        Some((backup.display().to_string(), e.to_string()));
                    self.leases.clear();
                    self.recompute_outstanding();
                }
            }
        }
        self.leases_path = Some(path);
        Ok(())
    }

    fn recompute_outstanding(&mut self) {
        self.outstanding_global_rent = 0;
        self.outstanding_per_requester.clear();
        for lease in self.leases.values() {
            self.outstanding_global_rent = self
                .outstanding_global_rent
                .saturating_add(lease.rent_lamports);
            *self
                .outstanding_per_requester
                .entry(lease.requester_id.clone())
                .or_insert(0) += lease.rent_lamports;
            let nf_exp = lease
                .created_at_utc
                .saturating_add(SPONSOR_NULLIFIER_LEASE_TTL_S);
            for nf_hex in [&lease.nf_0_hex, &lease.nf_1_hex] {
                if let Ok(bytes) = hex::decode(nf_hex)
                    && let Ok(arr) = <[u8; 32]>::try_from(bytes)
                {
                    let cur = self.leased_nullifiers.entry(arr).or_insert(0);
                    *cur = (*cur).max(nf_exp);
                }
            }
        }
    }

    fn persist_leases(&self) -> Result<()> {
        let Some(path) = &self.leases_path else {
            return Ok(());
        };
        let bytes = serde_json::to_vec_pretty(&self.leases)
            .map_err(|e| MakerError::Io(format!("serialize sponsor leases: {e}")))?;
        let tmp = path.with_extension("json.tmp");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .map_err(|e| MakerError::Io(format!("open temp sponsor leases: {e}")))?;
            f.write_all(&bytes)
                .map_err(|e| MakerError::Io(format!("write sponsor leases: {e}")))?;
            f.sync_all()
                .map_err(|e| MakerError::Io(format!("fsync sponsor leases: {e}")))?;
        }
        fs::rename(&tmp, path)
            .map_err(|e| MakerError::Io(format!("rename sponsor leases: {e}")))?;
        if let Some(parent) = path.parent() {
            let dir_f = File::open(parent)
                .map_err(|e| MakerError::Io(format!("open sponsor parent dir: {e}")))?;
            dir_f
                .sync_all()
                .map_err(|e| MakerError::Io(format!("fsync sponsor parent dir: {e}")))?;
        }
        Ok(())
    }

    /// Resolves all static + optional frozen-ALT loaded account keys for a decoded
    /// Solana message, rejecting any unrecognized lookup table.
    fn resolve_message_keys(
        &self,
        msg: &Message,
        pool_accounts: &PoolAccounts,
        frozen_alt_key: Option<Pubkey>,
    ) -> Result<Vec<Pubkey>> {
        let mut keys = msg.static_keys.clone();
        if let Some(lookups) = &msg.lookups
            && !lookups.is_empty()
        {
            let Some(expected_alt) = frozen_alt_key else {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "unexpected address lookup table in sponsored transaction",
                ));
            };
            let alt_addrs = frozen_alt_addresses(pool_accounts, &self.deployment);
            let mut loaded_w = Vec::new();
            let mut loaded_r = Vec::new();
            for l in lookups {
                if l.table != expected_alt {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "non-frozen address lookup table forbidden in sponsored transaction",
                    ));
                }
                for &idx in &l.writable {
                    let k = *alt_addrs.get(idx as usize).ok_or_else(|| {
                        MakerError::http(HttpErrorCode::InvalidRequest, "ALT writable index OOB")
                    })?;
                    loaded_w.push(k);
                }
                for &idx in &l.readonly {
                    let k = *alt_addrs.get(idx as usize).ok_or_else(|| {
                        MakerError::http(HttpErrorCode::InvalidRequest, "ALT readonly index OOB")
                    })?;
                    loaded_r.push(k);
                }
            }
            keys.extend(loaded_w);
            keys.extend(loaded_r);
        }
        Ok(keys)
    }

    /// Parses and bounds ComputeBudget instructions; returns `(cu_limit, unit_price, max_prio_fee)`.
    fn parse_compute_budget_ix(
        data: &[u8],
        cu_limit: &mut Option<u32>,
        unit_price: &mut Option<u64>,
        max_cu: u32,
    ) -> Result<()> {
        if data.is_empty() {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "empty ComputeBudget instruction",
            ));
        }
        match data[0] {
            // SetComputeUnitLimit(u32)
            2 if data.len() == 5 => {
                if cu_limit.is_some() {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "duplicate SetComputeUnitLimit",
                    ));
                }
                let lim = u32::from_le_bytes(data[1..5].try_into().expect("4"));
                if lim == 0 || lim > max_cu {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        format!("sponsored CU limit {lim} exceeds bound {max_cu}"),
                    ));
                }
                *cu_limit = Some(lim);
                Ok(())
            }
            // SetComputeUnitPrice(u64)
            3 if data.len() == 9 => {
                if unit_price.is_some() {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "duplicate SetComputeUnitPrice",
                    ));
                }
                let price = u64::from_le_bytes(data[1..9].try_into().expect("8"));
                *unit_price = Some(price);
                Ok(())
            }
            _ => Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "unsupported ComputeBudget instruction in sponsored tx",
            )),
        }
    }

    fn prio_fee_lamports(cu_limit: u32, unit_price_micro: u64) -> Result<u64> {
        let total = ((cu_limit as u128) * (unit_price_micro as u128)).div_ceil(1_000_000);
        let lamports = u64::try_from(total).map_err(|_| {
            MakerError::http(HttpErrorCode::InvalidRequest, "priority fee overflow")
        })?;
        if lamports > MAX_SPONSOR_TX_PRIO_FEE_LAMPORTS {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "sponsored tx priority fee exceeds safety ceiling",
            ));
        }
        Ok(lamports)
    }

    /// Decodes `create_swap_wire`, `fund_swap_wire`, and optional `tip_tx_wire`
    /// directly from raw Solana transaction bytes, enforces strict instruction
    /// allowlists (zero `spl_memo_v2`), verifies the Groth16 proof
    /// cryptographically against the pinned pool verifying key, verifies
    /// `RootHistory`, unspent nullifiers, fee binding, vault recipient,
    /// `adapter_data_hash`, `public_out >= vault_required`, live rent, and rent
    /// caps (`M2-P0-02`).
    pub fn verify_request(
        &self,
        req: &SponsorRequest,
        ctx: &SponsorChainContext,
    ) -> Result<VerifiedSponsorBundle> {
        let verifier = self.verifier.as_ref().ok_or_else(|| {
            MakerError::http(
                HttpErrorCode::SponsorUnavailable,
                "pinned pool Groth16 verifying key not loaded",
            )
        })?;

        let pool_accounts = PoolAccounts::new(ctx.pool_program_id, ctx.root_history);

        // --- 1. Decode & validate tx 1 (`create_swap_wire`) ---
        let tx1 = Transaction::decode(&req.create_swap_wire).map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("malformed create_swap_wire: {e}"),
            )
        })?;
        tx1.message.validate_header().map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("invalid create_swap header: {e}"),
            )
        })?;
        if tx1.message.signers() != [self.maker_fee_payer] {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "create_swap_wire must have maker_fee_payer as sole required signer",
            ));
        }
        let keys1 = self.resolve_message_keys(&tx1.message, &pool_accounts, ctx.frozen_alt_key)?;
        if keys1.contains(&spl_memo_v2()) {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "spl_memo_v2 strictly forbidden in sponsored create_swap_wire",
            ));
        }
        let mut cu1 = None;
        let mut up1 = None;
        let mut decoded_terms: Option<SwapTerms> = None;
        for ix in &tx1.message.instructions {
            let pid = *keys1.get(ix.program_id_index as usize).ok_or_else(|| {
                MakerError::http(HttpErrorCode::InvalidRequest, "create_swap program OOB")
            })?;
            if pid == compute_budget() {
                Self::parse_compute_budget_ix(&ix.data, &mut cu1, &mut up1, MAX_SPONSOR_CREATE_CU)?;
            } else if pid == self.deployment.program_id {
                if decoded_terms.is_some() {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "multiple escrow instructions in create_swap_wire",
                    ));
                }
                if ix.data.len() != 305
                    || EscrowIxKind::from_disc(ix.data[0]) != Some(EscrowIxKind::CreateSwap)
                {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "tx 1 escrow instruction must be create_swap (0x09, 305 bytes)",
                    ));
                }
                let terms = SwapTerms::from_bytes(&ix.data[1..]).map_err(|e| {
                    MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        format!("invalid SwapTerms in create_swap_wire: {e}"),
                    )
                })?;
                let addrs = terms.addresses(&self.deployment.program_id);
                let expected_accts = [self.maker_fee_payer, addrs.state, SYSTEM_PROGRAM];
                if ix.accounts.len() != expected_accts.len() {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "create_swap account count mismatch",
                    ));
                }
                for (pos, expected) in expected_accts.iter().enumerate() {
                    let actual = keys1.get(ix.accounts[pos] as usize).ok_or_else(|| {
                        MakerError::http(HttpErrorCode::InvalidRequest, "create_swap account OOB")
                    })?;
                    if actual != expected {
                        return Err(MakerError::http(
                            HttpErrorCode::InvalidRequest,
                            format!("create_swap account[{pos}] mismatch"),
                        ));
                    }
                }
                decoded_terms = Some(terms);
            } else {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "disallowed program instruction in create_swap_wire",
                ));
            }
        }
        let terms = decoded_terms.ok_or_else(|| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                "create_swap_wire missing create_swap instruction",
            )
        })?;
        // Fable S3 L8: require an explicit SetComputeUnitLimit instruction on tx1.
        let cu1_val = cu1.ok_or_else(|| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                "create_swap_wire missing mandatory SetComputeUnitLimit instruction",
            )
        })?;
        let addrs = terms.addresses(&self.deployment.program_id);
        let swap_id_hex = hex::encode(addrs.terms_hash);
        if self.leases.contains_key(&swap_id_hex) {
            return Err(MakerError::http(
                HttpErrorCode::Conflict,
                "swap sponsorship already in progress or leased",
            ));
        }
        let prio1 = Self::prio_fee_lamports(cu1_val, up1.unwrap_or(0))?;

        // --- 2. Decode & validate tx 2 (`fund_swap_wire`) ---
        let tx2 = Transaction::decode(&req.fund_swap_wire).map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("malformed fund_swap_wire: {e}"),
            )
        })?;
        tx2.message.validate_header().map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("invalid fund_swap header: {e}"),
            )
        })?;
        if tx2.message.signers() != [self.maker_fee_payer] {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "fund_swap_wire must have maker_fee_payer as sole required signer",
            ));
        }
        // SVC-D-02: require tx1 and tx2 to share the same recent_blockhash, and
        // validate it against the cached recent blockhash set when available.
        if tx1.message.recent_blockhash != tx2.message.recent_blockhash {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "create_swap_wire and fund_swap_wire must share the same recent_blockhash",
            ));
        }
        if !ctx.recent_blockhashes.is_empty()
            && !ctx.recent_blockhashes.contains(&tx1.message.recent_blockhash)
        {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "sponsored transaction recent_blockhash is stale or unknown",
            ));
        }
        let keys2 = self.resolve_message_keys(&tx2.message, &pool_accounts, ctx.frozen_alt_key)?;
        if keys2.contains(&spl_memo_v2()) {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "spl_memo_v2 strictly forbidden in sponsored fund_swap_wire",
            ));
        }
        let mut cu2 = None;
        let mut up2 = None;
        let mut decoded_fund: Option<TransactArgs> = None;
        for ix in &tx2.message.instructions {
            let pid = *keys2.get(ix.program_id_index as usize).ok_or_else(|| {
                MakerError::http(HttpErrorCode::InvalidRequest, "fund_swap program OOB")
            })?;
            if pid == compute_budget() {
                Self::parse_compute_budget_ix(&ix.data, &mut cu2, &mut up2, MAX_SPONSOR_FUND_CU)?;
            } else if pid == self.deployment.program_id {
                if decoded_fund.is_some() {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "multiple escrow instructions in fund_swap_wire",
                    ));
                }
                if ix.data.len() != 494
                    || EscrowIxKind::from_disc(ix.data[0]) != Some(EscrowIxKind::FundSwapFromPool)
                {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "tx 2 escrow instruction must be fund_swap_from_pool (0x0a, 494 bytes)",
                    ));
                }
                let mut args = TransactArgs::decode_fields(&ix.data[1..]).map_err(|e| {
                    MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        format!("invalid TransactArgs in fund_swap_wire: {e}"),
                    )
                })?;
                if (args.flags & FLAG_HAS_ADAPTER_DATA_HASH) != 0 {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "fund_swap_from_pool wire flags must clear bit 1 (escrow appends terms_hash)",
                    ));
                }
                if (args.flags & FLAG_BIND_FEE_RECIPIENT) == 0 {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "bind_fee_recipient flag must be 1",
                    ));
                }
                if args.public_in != 0 || args.public_out == 0 {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "fund_swap_from_pool must have public_in == 0 and public_out > 0",
                    ));
                }
                args.flags |= FLAG_HAS_ADAPTER_DATA_HASH;
                args.adapter_data_hash = Some(addrs.terms_hash);
                args.validate_static().map_err(|e| {
                    MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        format!("TransactArgs static check failed: {e}"),
                    )
                })?;

                let (nf0_pda, _) = nullifier_pda(&ctx.pool_program_id, &args.nf_0);
                let (nf1_pda, _) = nullifier_pda(&ctx.pool_program_id, &args.nf_1);
                let expected_accts = [
                    self.maker_fee_payer,
                    addrs.state,
                    addrs.vault,
                    SYSTEM_PROGRAM,
                    ctx.pool_program_id,
                    pool_state_pda(&ctx.pool_program_id).0,
                    ctx.root_history,
                    pool_vault_pda(&ctx.pool_program_id).0,
                    nf0_pda,
                    nf1_pda,
                    self.self_fee_recipient,
                ];
                if ix.accounts.len() != expected_accts.len() {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "fund_swap_from_pool account count mismatch",
                    ));
                }
                for (pos, expected) in expected_accts.iter().enumerate() {
                    let actual = keys2.get(ix.accounts[pos] as usize).ok_or_else(|| {
                        MakerError::http(HttpErrorCode::InvalidRequest, "fund_swap account OOB")
                    })?;
                    if actual != expected {
                        return Err(MakerError::http(
                            HttpErrorCode::InvalidRequest,
                            format!("fund_swap_from_pool account[{pos}] mismatch"),
                        ));
                    }
                }
                decoded_fund = Some(args);
            } else {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "disallowed program instruction in fund_swap_wire",
                ));
            }
        }
        let fund_args = decoded_fund.ok_or_else(|| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                "fund_swap_wire missing fund_swap_from_pool instruction",
            )
        })?;
        // Fable S3 L8: require an explicit SetComputeUnitLimit instruction on tx2.
        let cu2_val = cu2.ok_or_else(|| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                "fund_swap_wire missing mandatory SetComputeUnitLimit instruction",
            )
        })?;
        let prio2 = Self::prio_fee_lamports(cu2_val, up2.unwrap_or(0))?;

        // --- 3. Optional separate Jito tip tx allowlist ---
        let mut tip_lamports = 0u64;
        if let Some(tip_wire) = &req.tip_tx_wire {
            let tx_tip = Transaction::decode(tip_wire).map_err(|e| {
                MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    format!("malformed tip_tx_wire: {e}"),
                )
            })?;
            tx_tip.message.validate_header().map_err(|e| {
                MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    format!("invalid tip_tx header: {e}"),
                )
            })?;
            if tx_tip
                .message
                .lookups
                .as_ref()
                .is_some_and(|l| !l.is_empty())
            {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "tip_tx_wire must not use lookup tables",
                ));
            }
            if let Some(tip_dest) = self.jito_tip_pubkey
                && tx_tip.message.signers().contains(&self.maker_fee_payer)
                && !tx_tip.message.static_keys.contains(&tip_dest)
            {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "maker refuses to sign arbitrary caller-supplied tip_tx_wire",
                ));
            }
            if tx_tip.message.static_keys.contains(&spl_memo_v2()) {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "spl_memo_v2 strictly forbidden in tip_tx_wire",
                ));
            }
            let mut saw_transfer = false;
            for ix in &tx_tip.message.instructions {
                let pid = *tx_tip
                    .message
                    .static_keys
                    .get(ix.program_id_index as usize)
                    .ok_or_else(|| {
                        MakerError::http(HttpErrorCode::InvalidRequest, "tip_tx program OOB")
                    })?;
                if pid == compute_budget() {
                    let mut c = None;
                    let mut u = None;
                    Self::parse_compute_budget_ix(&ix.data, &mut c, &mut u, 50_000)?;
                } else if pid == SYSTEM_PROGRAM {
                    if saw_transfer || ix.data.len() != 12 || ix.data[0..4] != 2u32.to_le_bytes() {
                        return Err(MakerError::http(
                            HttpErrorCode::InvalidRequest,
                            "tip_tx_wire must contain a single SystemProgram transfer",
                        ));
                    }
                    let amt = u64::from_le_bytes(ix.data[4..12].try_into().expect("8"));
                    if amt == 0 || amt > ctx.gas_and_tip_lamports {
                        return Err(MakerError::http(
                            HttpErrorCode::InvalidRequest,
                            "tip_tx_wire amount exceeds gas_and_tip_lamports bound",
                        ));
                    }
                    tip_lamports = amt;
                    saw_transfer = true;
                } else {
                    return Err(MakerError::http(
                        HttpErrorCode::InvalidRequest,
                        "disallowed program instruction in tip_tx_wire",
                    ));
                }
            }
            if !saw_transfer {
                return Err(MakerError::http(
                    HttpErrorCode::InvalidRequest,
                    "tip_tx_wire missing SystemProgram transfer",
                ));
            }
        }

        // --- 4. RootHistory & nullifier checks ---
        if !ctx.known_roots.contains(&fund_args.root) {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "pool root is not present in RootHistory",
            ));
        }
        if ctx.spent_nullifiers.contains(&fund_args.nf_0)
            || ctx.spent_nullifiers.contains(&fund_args.nf_1)
        {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "input nullifier already spent",
            ));
        }
        if self.leased_nullifiers.contains_key(&fund_args.nf_0)
            || self.leased_nullifiers.contains_key(&fund_args.nf_1)
        {
            return Err(MakerError::http(
                HttpErrorCode::Conflict,
                "input nullifier already leased by an active sponsorship",
            ));
        }
        if let Some(ref checker) = self.nullifier_checker
            && (checker(&fund_args.nf_0)? || checker(&fund_args.nf_1)?)
        {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "input nullifier already spent on-chain",
            ));
        }

        // --- 5. Cryptographic Groth16 proof verification against pinned pool VK ---
        let eh = ext_hash(&ExtInputs {
            program_id: &ctx.pool_program_id,
            flags: fund_args.flags,
            depositor: &self.maker_fee_payer,
            recipient: &addrs.vault,
            fee_recipient: &self.self_fee_recipient,
            adapter_data_hash: Some(&addrs.terms_hash),
            public_in: 0,
            public_out: fund_args.public_out,
            fee: fund_args.fee,
            ct_0: &fund_args.ct_0,
            ct_1: &fund_args.ct_1,
        })
        .map_err(|e| {
            MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!("ext_hash computation failed: {e}"),
            )
        })?;
        let packed = pack_amounts(fund_args.public_in, fund_args.public_out, fund_args.fee);
        let publics: [[u8; 32]; N_PUBLIC] = [
            fund_args.root,
            fund_args.nf_0,
            fund_args.nf_1,
            fund_args.cm_0,
            fund_args.cm_1,
            packed,
            eh,
        ];
        if !verifier.verify_128(&fund_args.proof, &publics)? {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                "off-chain cryptographic Groth16 proof verification failed",
            ));
        }

        // --- 6. Vault funding & live-rent fee sufficiency ---
        let df = deployer_fee(terms.payout_amount, self.deployment.deployer_fee_bps)?;
        let vault_required = terms
            .payout_amount
            .checked_add(df)
            .and_then(|v| v.checked_add(terms.claim_stipend))
            .ok_or_else(|| {
                MakerError::http(HttpErrorCode::InvalidRequest, "vault_required overflow")
            })?;
        if fund_args.public_out < vault_required {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!(
                    "public_out {} < vault_required {vault_required}",
                    fund_args.public_out
                ),
            ));
        }
        let min_fee = ctx
            .state_rent_lamports
            .saturating_add(ctx.rent_min_0_lamports.saturating_mul(2))
            .saturating_add(ctx.gas_and_tip_lamports)
            .saturating_add(prio1)
            .saturating_add(prio2);
        if fund_args.fee < min_fee {
            return Err(MakerError::http(
                HttpErrorCode::InvalidRequest,
                format!(
                    "sponsored fee {} below live-rent minimum {min_fee}",
                    fund_args.fee
                ),
            ));
        }

        // --- 7. Global & per-requester outstanding rent and active lease caps ---
        let active_for_req = self
            .leases
            .values()
            .filter(|l| l.requester_id == req.requester_id)
            .count();
        if active_for_req >= MAX_ACTIVE_LEASES_PER_REQUESTER {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "per-requester active sponsor lease cap exceeded",
            ));
        }
        let rent_advance = ctx.state_rent_lamports;
        if self.outstanding_global_rent.saturating_add(rent_advance) > self.max_global_rent_lamports
        {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "global sponsored rent cap exceeded",
            ));
        }
        let per_req = self
            .outstanding_per_requester
            .get(&req.requester_id)
            .copied()
            .unwrap_or(0);
        if per_req.saturating_add(rent_advance) > self.max_per_requester_rent_lamports {
            return Err(MakerError::http(
                HttpErrorCode::CapacityExhausted,
                "per-requester sponsored rent cap exceeded",
            ));
        }

        Ok(VerifiedSponsorBundle {
            swap_id_hex,
            terms,
            fund_args,
            rent_advance_lamports: rent_advance,
            tip_lamports,
        })
    }

    /// Verifies and submits strictly atomically, delegating to
    /// [`Self::reserve_lease_with_nullifiers`] so no code path can bypass global,
    /// per-requester, duplicate-swap, or nullifier-lease guards (`SVC-D-05`).
    pub fn verify_and_submit(
        &mut self,
        req: &SponsorRequest,
        ctx: &SponsorChainContext,
        submitter: &dyn AtomicBundleSubmitter,
        now_utc: i64,
    ) -> Result<SponsorSubmission> {
        self.prune_expired_leases(now_utc);
        let verified = self.verify_request(req, ctx)?;
        self.reserve_lease_with_nullifiers(
            verified.swap_id_hex.clone(),
            req.requester_id.clone(),
            verified.rent_advance_lamports,
            Some((verified.fund_args.nf_0, verified.fund_args.nf_1)),
            now_utc,
        )?;
        match submitter.submit_atomic(
            &req.create_swap_wire,
            &req.fund_swap_wire,
            req.tip_tx_wire.as_deref(),
        ) {
            Ok(res) => Ok(res),
            Err(e) => {
                let _ = self.release_swap_lease(&verified.swap_id_hex);
                Err(e)
            }
        }
    }

    /// Releases a persisted sponsored rent lease upon swap settlement or cancellation.
    pub fn release_swap_lease(&mut self, swap_id_hex: &str) -> Result<bool> {
        if let Some(lease) = self.leases.remove(swap_id_hex) {
            for nf_hex in [&lease.nf_0_hex, &lease.nf_1_hex] {
                if let Ok(bytes) = hex::decode(nf_hex)
                    && let Ok(arr) = <[u8; 32]>::try_from(bytes)
                {
                    self.leased_nullifiers.remove(&arr);
                }
            }
            self.recompute_outstanding();
            self.persist_leases()?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Releases any expired sponsor leases (`now_utc > expires_at_utc`) and expired
    /// nullifier leases.
    pub fn prune_expired_leases(&mut self, now_utc: i64) -> usize {
        self.leased_nullifiers.retain(|_, exp| now_utc <= *exp);
        let before = self.leases.len();
        self.leases.retain(|_, l| now_utc <= l.expires_at_utc);
        let removed = before.saturating_sub(self.leases.len());
        if removed > 0 {
            self.recompute_outstanding();
            let _ = self.persist_leases();
        }
        removed
    }

    pub fn release_rent(&mut self, requester_id: &str, rent_lamports: u64) {
        self.outstanding_global_rent = self.outstanding_global_rent.saturating_sub(rent_lamports);
        if let Some(v) = self.outstanding_per_requester.get_mut(requester_id) {
            *v = v.saturating_sub(rent_lamports);
        }
    }
}
